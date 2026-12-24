// Drives Chromium with Playwright inside Microsoft's image, next to the target. It only observes and reports;
// the step on the host decides what the observations mean.
// Usage: node browser.cjs --start URL --via HOST:PORT [--account FILE]
// URL is what the user calls the application; the connection for it always goes to HOST:PORT.
'use strict';
const fs = require('fs');
const { chromium } = require('/app/node_modules/playwright-core');

const WORK = '/work';
const spec = JSON.parse(fs.readFileSync(`${WORK}/input.json`, 'utf8'));
const option = name => process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : null;
const start = option('--start'), via = option('--via');
let account = null;
if (option('--account')) {
  account = JSON.parse(fs.readFileSync(option('--account'), 'utf8'));
  fs.unlinkSync(option('--account'));  // it is needed only once, so it does not stay on disk
}
const origin = new URL(start).origin;
const deadline = Date.now() + spec.seconds * 1000;
const WIDTHS = [375, 768, 1280];
const UNSAFE = new RegExp(spec.unsafe, 'i');  // links that sign out or change data; shared with the other checks
const RISKY = /send|deploy|publish|approve|reject|submit order/i;  // more words, for buttons and forms
const PERSONAL = /password|e-?mail|account|profile|setting|security/i;  // forms that could change the test account
const risky = words => UNSAFE.test(words) || RISKY.test(words);
const unsafeUrl = url => { const u = new URL(url); return UNSAFE.test(u.pathname + u.search); };

// Every spelling in which a page or URL may carry the password.
const html = text => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
const secrets = account ? [...new Set([account.password, encodeURIComponent(account.password), encodeURI(account.password),
  encodeURIComponent(account.password).replace(/%20/g, '+'), new URLSearchParams({ x: account.password }).toString().slice(2),
  html(account.password), JSON.stringify(account.password).slice(1, -1), Buffer.from(account.password).toString('base64'),
  Buffer.from(`${account.username}:${account.password}`).toString('base64')])].sort((a, b) => b.length - a.length) : [];
const mask = text => secrets.reduce((done, secret) => done.split(secret).join('[REDACTED]'), text);
const carriesSecret = text => secrets.some(secret => text.includes(secret));

const left = () => deadline - Date.now();
const clean = url => { const u = new URL(url); return u.pathname + (u.search ? u.search.slice(0, 200) : ''); };
const sameOrigin = url => { try { return new URL(url).origin === origin; } catch { return false; } };

// Runs in the page. Returns plain facts about its structure.
function inspect() {
  const visible = e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const show = e => e.outerHTML.replace(/\svalue="[^"]*"/g, '').slice(0, 160);
  const name = e => (e.getAttribute('aria-label') || e.getAttribute('title') || e.innerText || e.value
    || (e.getAttribute('aria-labelledby') || '').split(/\s+/).map(i => document.getElementById(i)?.innerText || '').join('')
    || [...e.querySelectorAll('img[alt],svg title')].map(i => i.getAttribute('alt') || i.textContent).join('')).trim();
  const issues = [];
  const add = (rule, items) => { if (items.length) issues.push({ rule, count: items.length, samples: items.slice(0, 5) }); };
  add('html-lang', document.documentElement.getAttribute('lang') ? [] : ['<html>']);
  add('document-title', document.title.trim() ? [] : ['<title>']);
  add('image-alt', [...document.images].filter(i => !i.hasAttribute('alt') && i.getAttribute('role') !== 'presentation').map(show));
  const fields = [...document.querySelectorAll('input,select,textarea')].filter(e => visible(e)
    && !['hidden', 'submit', 'button', 'reset', 'image'].includes(e.type));
  add('label', fields.filter(e => !e.labels?.length && !e.getAttribute('aria-label') && !e.getAttribute('aria-labelledby')
    && !e.title).map(show));
  // An <input type=submit> without a value still gets a default name from the browser, so only real buttons count.
  add('button-name', [...document.querySelectorAll('button,[role=button]')].filter(e => visible(e) && !name(e)).map(show));
  add('link-name', [...document.querySelectorAll('a[href]')].filter(e => visible(e) && !name(e)).map(show));
  const headings = [...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].filter(visible);
  add('heading-order', headings.filter((h, i) => i && +h.tagName[1] > +headings[i - 1].tagName[1] + 1).map(show));
  add('missing-h1', headings.length && !headings.some(h => h.tagName === 'H1') ? [show(headings[0])] : []);
  const zoom = document.querySelector('meta[name=viewport]')?.content || '';
  add('viewport-zoom', /user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0*)?\s*(,|$)/.test(zoom) ? [zoom] : []);

  // Contrast, only where the background is a plain colour, so that images and gradients cause no false alarms.
  const colour = text => { const m = text.match(/rgba?\(([\d.]+), ([\d.]+), ([\d.]+)(?:, ([\d.]+))?\)/);
    return m && { rgb: [+m[1], +m[2], +m[3]], a: m[4] === undefined ? 1 : +m[4] }; };
  const light = rgb => { const [r, g, b] = rgb.map(v => (v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const faint = [];
  for (const e of [...document.querySelectorAll('body *')].slice(0, 3000)) {
    if (![...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) || !visible(e) || e.disabled) continue;
    const style = getComputedStyle(e), fore = colour(style.color);
    let back = null, solid = !!fore && fore.a === 1;
    for (let p = e; p && solid && !back; p = p.parentElement) {
      const s = getComputedStyle(p), c = colour(s.backgroundColor);
      if (s.backgroundImage !== 'none' || +s.opacity < 1) solid = false;
      else if (c && c.a === 1) back = c.rgb;
      else if (c && c.a > 0) solid = false;
    }
    if (!solid) continue;
    const [a, b] = [light(fore.rgb), light(back || [255, 255, 255])];
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const size = parseFloat(style.fontSize), large = size >= 24 || (size >= 18.66 && +style.fontWeight >= 700);
    if (ratio < (large ? 3 : 4.5)) faint.push(`${ratio.toFixed(2)}:1 ${show(e)}`);
  }
  add('color-contrast', faint);

  return {
    title: document.title.slice(0, 120), issues,
    links: [...document.querySelectorAll('a[href]')].map(a => ({ href: String(a.href), text: name(a).slice(0, 80) })).slice(0, 300),
    images: [...document.images].filter(i => i.complete && !i.naturalWidth && i.src).map(i => i.src).slice(0, 20),
    text: document.body ? document.body.innerText.trim().length + document.body.querySelectorAll('img,canvas,svg,video').length : 0,
    login: !!document.querySelector('input[type=password]'),
    forms: [...document.forms].slice(0, 10).map((f, index) => {
      // Attributes, because a field called "action" or "id" hides the property of the same name.
      const attribute = key => f.getAttribute(key) || '';
      const action = new URL(attribute('action') || location.href, location.href).href;
      const elements = [...f.querySelectorAll('input,select,textarea')];
      return { index, action, method: (attribute('method') || 'get').toLowerCase(),
        words: `${action} ${attribute('id')} ${attribute('name')} ${attribute('class')} ${f.innerText} ${elements.filter(e => e.type === 'submit').map(e => e.value).join(' ')}`.slice(0, 600),
        label: (attribute('aria-label') || attribute('id') || attribute('name') || new URL(action).pathname).slice(0, 60),
        required: elements.filter(e => e.required).length,
        typed: elements.filter(e => ['email', 'url', 'number', 'date'].includes(e.type)).length,
        secret: elements.some(e => e.type === 'password'), files: elements.some(e => e.type === 'file') };
    }),
  };
}

// Runs in the page: put harmless made-up values into one form.
function fillForm([index, good]) {
  const values = { email: 'shrike@example.com', url: 'https://example.com/', number: '1', tel: '5550100', date: '2024-01-01',
    'datetime-local': '2024-01-01T10:00', month: '2024-01', time: '10:00', week: '2024-W01', color: '#336699',
    password: 'Synthetic-Passw0rd!', search: 'shrike', text: 'Shrike test' };
  const form = document.forms[index];
  for (const e of form.querySelectorAll('input,select,textarea')) {
    if (e.disabled || e.readOnly || ['hidden', 'submit', 'button', 'reset', 'file', 'image'].includes(e.type)) continue;
    if (e.type === 'checkbox' || e.type === 'radio') { if (good && e.required) e.checked = true; continue; }
    if (e.tagName === 'SELECT') { if (good) e.selectedIndex = [...e.options].findIndex(o => o.value && !o.disabled); continue; }
    let value = good ? (values[e.type] || 'Shrike test') : (e.type === 'email' || e.type === 'url' ? 'not valid' : '');
    if (good && e.type === 'number' && e.min) value = e.min;
    if (good && e.maxLength > 0) value = value.slice(0, e.maxLength);
    // Frameworks replace the value property, so use the original setter and tell them about the change.
    const kind = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement : HTMLInputElement;
    try { Object.getOwnPropertyDescriptor(kind.prototype, 'value').set.call(e, value); } catch { continue; }
    e.dispatchEvent(new Event('input', { bubbles: true }));
    e.dispatchEvent(new Event('change', { bubbles: true }));
  }
  return form.checkValidity();
}

function watch(page) {
  const log = { console: [], errors: [], failed: [] };
  const push = (list, item) => { if (list.length < 20) list.push(item); };
  page.on('console', m => {
    const at = m.location().url || '';
    // Failed loads are reported from the network events, with their status.
    if (m.type() === 'error' && !/Failed to load resource|ERR_BLOCKED_BY_CLIENT/.test(m.text()) && (!at || sameOrigin(at)))
      push(log.console, m.text().slice(0, 500));
  });
  page.on('pageerror', e => push(log.errors, String(e.stack || e).slice(0, 800)));
  page.on('requestfailed', r => {
    const why = r.failure()?.errorText || '';
    if (sameOrigin(r.url()) && !/ERR_ABORTED|BLOCKED_BY_CLIENT/.test(why)) push(log.failed, { url: clean(r.url()), kind: r.resourceType(), why });
  });
  page.on('response', r => {
    if (r.status() >= 400 && sameOrigin(r.url()) && !(r.request().isNavigationRequest() && r.frame() === page.mainFrame()))
      push(log.failed, { url: clean(r.url()), kind: r.request().resourceType(), why: `HTTP ${r.status()}` });
  });
  page.on('dialog', d => d.dismiss().catch(() => {}));
  return log;
}

async function main() {
  const at = new URL(start), host = `${at.hostname}:${at.port || (at.protocol === 'https:' ? 443 : 80)}`;
  const browser = await chromium.launch({ channel: 'chromium', args: [
    // Enforced below the page: redirects, scripts and sockets cannot reach any other host or port. The first
    // matching rule wins.
    `--host-resolver-rules=MAP ${host} ${via}, MAP * ~NOTFOUND`, '--disable-dev-shm-usage'] });
  const context = await browser.newContext(settings);
  context.setDefaultTimeout(10000);
  const result = { reachable: false, pages: [], links: [], forms: [], buttons: [], thirdParty: [], skipped: [],
    login: null, withheld: 0, unvisited: 0, version: browser.version() };
  const thirdParty = new Set();
  await context.route('**/*', route => {
    const url = route.request().url();
    if (sameOrigin(url) || /^(data|blob|about):/.test(url)) return route.continue();
    try { thirdParty.add(new URL(url).host); } catch { /* not a URL we can name */ }
    return route.abort('blockedbyclient');
  });

  context.on('request', r => { if (result.login && carriesSecret(r.url())) result.login.inUrl = true; });

  const queue = [start, ...spec.routes.map(r => origin + r)], seen = new Set(), linked = new Map();
  let shots = 0;

  async function visit(url) {
    const page = await context.newPage(), log = watch(page), path = clean(url);
    let away = '';  // set when the server redirects to another host, which the resolver rule then refuses
    page.on('request', r => { if (r.isNavigationRequest() && r.frame() === page.mainFrame() && !sameOrigin(r.url())) away = r.url(); });
    try {
      const began = Date.now();
      let response = await page.goto(url, { waitUntil: 'load', timeout: 20000 });
      await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});
      // The application may end the session, for example because another check signs in or out with the same account.
      if (result.login?.ok && result.login.again < 3 && !seen.has('login') && await page.locator(PASSWORD).count()) {
        result.login.again++;
        if ((await signIn(context, account.password)).ok) {
          response = await page.goto(url, { waitUntil: 'load', timeout: 20000 });
          await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});
        }
      }
      result.reachable = true;
      const status = response ? response.status() : 0;
      const kind = response ? response.headers()['content-type'] || '' : '';
      if (!kind.includes('html')) return;
      const facts = await page.evaluate(inspect);
      const entry = { path, status, ms: Date.now() - began, title: facts.title, a11y: facts.issues, login: facts.login,
        images: facts.images.filter(sameOrigin).map(clean), empty: facts.text === 0, overflow: [], shots: [], ...log };
      result.pages.push(entry);
      const label = `page-${String(result.pages.length).padStart(2, '0')}`;
      for (const width of [...WIDTHS].reverse()) {
        await page.setViewportSize({ width, height: 800 });
        await page.waitForTimeout(150);
        const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (extra > 1) entry.overflow.push({ width, extra });
        if (shots < spec.maxShots && (width === 1280 || extra > 1)) {
          if (await shows(page)) { result.withheld++; continue; }
          const file = `${label}-${width}.png`;
          await page.screenshot({ path: `${WORK}/${file}`, timeout: 10000 }).then(() => { entry.shots.push(file); shots++; }, () => {});
        }
      }
      if (status >= 400) return;
      for (const link of facts.links) {
        if (!sameOrigin(link.href)) continue;
        const next = link.href.split('#')[0];
        if (unsafeUrl(next) || UNSAFE.test(link.text)) {
          result.skipped.push(`link ${clean(next)}`);
          continue;
        }
        if (!linked.has(next)) linked.set(next, path);
        queue.push(next);
      }
      if (spec.interact) {
        for (const form of facts.forms) await tryForm(context, url, path, form, result);
        await tryButtons(context, url, path, result);
      }
    } catch (error) {
      if (/^https?:/.test(away)) { result.reachable = true; thirdParty.add(new URL(away).host); return; }
      result.pages.push({ path, status: 0, ms: 0, title: '', a11y: [], images: [], empty: false, overflow: [], shots: [],
        login: false, ...log, navigation: String(error.message || error).split('\n')[0].slice(0, 300) });
    } finally { await page.close().catch(() => {}); }
  }

  if (account) {
    // The login page itself is only visible before signing in.
    const loginUrl = new URL(account.login_path, origin).href;
    seen.add('login').add(loginUrl);
    await visit(loginUrl);
    seen.delete('login');
    result.login = { ok: false, found: false, detail: '', inUrl: false, again: 0 };
    let wrong = { ok: false };
    if (!account.success_text) {
      const other = await browser.newContext(settings);
      wrong = await signIn(other, 'shrike-wrong-password');
      await other.close();
    }
    Object.assign(result.login, await signIn(context, account.password));
    if (wrong.ok && result.login.ok) Object.assign(result.login, { ok: false,
      detail: 'A wrong password gave the same result as the right one, so the login cannot be verified. Set success_text' });
    if (!result.login.ok) await context.clearCookies();
  }
  while (queue.length && result.pages.length < spec.maxPages && left() > 20000) {
    const url = queue.shift().split('#')[0];
    if (seen.has(url)) continue;
    seen.add(url);
    await visit(url);
  }
  result.unvisited = [...new Set(queue.map(u => u.split('#')[0]))].filter(u => !seen.has(u)).length;

  // Links not opened above are requested by the browser, so that names, cookies and restrictions are the same. The
  // separate context ignores the page's Content-Security-Policy, which may forbid requests made by scripts.
  const checking = await browser.newContext({ bypassCSP: true, serviceWorkers: 'block', ignoreHTTPSErrors: true,
    storageState: await context.storageState() });
  const checker = await checking.newPage();
  const usable = await checker.goto(start, { waitUntil: 'commit', timeout: 20000 }).then(() => true, () => false);
  for (const [url, from] of [...linked].slice(0, 80)) {
    if (left() < 5000) break;
    const visited = result.pages.find(p => p.path === clean(url));
    if (!visited && !usable) continue;
    // A redirect is not followed and shows as status 0 of the type "opaqueredirect"; it counts as working.
    const status = visited ? visited.status : await checker.evaluate(async u => {
      const r = await fetch(u, { redirect: 'manual', signal: AbortSignal.timeout(10000) });
      return r.type === 'opaqueredirect' ? 302 : r.status;
    }, url).catch(() => 0);
    result.links.push({ path: clean(url), from, status });
  }
  result.thirdParty = [...thirdParty].slice(0, 20);
  result.skipped = [...new Set(result.skipped)];
  await browser.close();
  return result;
}

const PASSWORD = 'input[type=password]:visible';
const settings = { viewport: { width: 1280, height: 800 }, serviceWorkers: 'block', ignoreHTTPSErrors: true, acceptDownloads: false };

// Whether the password can be read anywhere on the page. If so, no screenshot is taken of it.
async function shows(page) {
  if (!secrets.length) return false;
  for (const frame of page.frames()) {
    const text = await frame.evaluate(() => [document.documentElement.innerText, document.title,
      ...[...document.querySelectorAll('input:not([type=password]),textarea')].map(e => e.value)].join('\n')).catch(() => '');
    if (carriesSecret(text)) return true;
  }
  return false;
}

// Sign in the way a person does. Success is judged in a new tab as well, because the crawl opens new tabs.
async function signIn(context, password) {
  const page = await context.newPage(), wanted = account.success_text;
  const failed = (found, detail) => ({ ok: false, found, detail: mask(detail) });
  const state = async () => JSON.stringify([await context.cookies(), await page.evaluate(() => JSON.stringify(localStorage)).catch(() => '')]);
  const has = async p => wanted ? (await p.locator('body').innerText().catch(() => '')).includes(wanted) : !(await p.locator(PASSWORD).count());
  try {
    const url = new URL(account.login_path, origin).href;
    await page.goto(url, { waitUntil: 'load', timeout: 20000 });
    const quote = JSON.stringify;
    let secret = page.locator(`input[name=${quote(account.password_field)}]:visible, input[id=${quote(account.password_field)}]:visible`).first();
    await secret.or(page.locator(PASSWORD).first()).first().waitFor({ timeout: 8000 }).catch(() => {});
    if (!await secret.count()) secret = page.locator(PASSWORD).first();
    if (!await secret.count()) return failed(false, `${account.login_path} shows no password field`);
    const form = page.locator('form').filter({ has: secret }).first(), inForm = await form.count() > 0;
    const area = inForm ? form : page;
    let user = area.locator(`input[name=${quote(account.username_field)}]:visible, input[id=${quote(account.username_field)}]:visible`).first();
    if (!await user.count()) user = area.locator('input[type=email]:visible, input[type=text]:visible, input:not([type]):visible').first();
    if (!await user.count()) return failed(false, `${account.login_path} shows no field for the user name`);
    if (wanted && await has(page)) return failed(false, 'success_text is already shown before signing in, so it proves nothing');
    if (inForm && !sameOrigin(await form.evaluate(f => new URL(f.getAttribute('action') || location.href, location.href).href)))
      return failed(false, 'The login form sends the password to another host');
    const before = await state();
    await user.fill(account.username);
    await secret.fill(password);
    const button = area.locator('button[type=submit]:visible, input[type=submit]:visible, button:not([type]):visible').first();
    if (await button.count()) await button.click(); else await secret.press('Enter');
    // Twice in a row, because a page that is just loading has no password field either.
    for (let i = 0, good = 0; good < 2; i++) {
      if (i === 30) return failed(true, wanted ? 'The success text did not appear after signing in'
        : 'The login form was sent, but the page still asks for the password');
      await page.waitForTimeout(400);
      good = await has(page) ? good + 1 : 0;
    }
    await page.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});
    const landing = sameOrigin(page.url()) ? page.url() : start;
    const changed = await state() !== before;
    const open = async tab => {
      await tab.goto(landing, { waitUntil: 'load', timeout: 20000 });
      await tab.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {});
      return tab.url() + (await tab.locator('body').innerText()).replace(/[\w+/=-]{16,}/g, '');
    };
    const second = await context.newPage(), anonymous = await context.browser().newContext(settings);
    try {
      const shown = await open(second);
      if (!await has(second)) return failed(true, 'The login worked, but a new tab was not signed in');
      // The state stays the same in an application that wrongly keeps the session identifier at login.
      if (!wanted && !changed && shown === await open(await anonymous.newPage()))
        return failed(true, 'The login form was sent, but no session was started');
    } finally { await second.close(); await anonymous.close(); }
    return { ok: true, found: true, detail: 'Signed in through the login form' };
  } catch (error) {
    return failed(false, String(error.message || error).split('\n')[0].slice(0, 300));
  } finally { await page.close().catch(() => {}); }
}

async function tryForm(context, url, path, form, result) {
  const label = `${form.label} on ${path}`, key = `${form.method} ${form.action} ${form.label}`;
  if (result.forms.length >= 20 || left() < 30000 || result.forms.some(f => f.key === key)) return;
  const personal = account && (form.secret || PERSONAL.test(form.words));
  if (risky(form.words) || form.files || !sameOrigin(form.action) || personal) {
    result.skipped.push(`form ${label}`);
    return;
  }
  const entry = { key, label, path, required: form.required, typed: form.typed, responses: [] };
  result.forms.push(entry);
  const page = await context.newPage(), log = watch(page);
  try {
    await page.goto(url, { waitUntil: 'load' });
    entry.emptyValid = await page.evaluate(fillForm, [form.index, false]);
    entry.goodValid = await page.evaluate(fillForm, [form.index, true]);
    log.errors.length = 0;  // errors from loading the page were already reported by the crawl
    page.on('response', r => {
      if (entry.responses.length < 10 && ['document', 'xhr', 'fetch'].includes(r.request().resourceType()) && sameOrigin(r.url()))
        entry.responses.push({ url: clean(r.url()), status: r.status(), method: r.request().method() });
    });
    await page.evaluate(i => {
      const f = document.forms[i];
      const b = f.querySelector('button:not([type=button]):not([type=reset]),input[type=submit]');
      if (b) b.click(); else HTMLFormElement.prototype.requestSubmit.call(f);
    }, form.index);
    await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
    await page.waitForTimeout(300);
  } catch (error) { entry.error = String(error.message || error).split('\n')[0].slice(0, 300); }
  entry.errors = log.errors;
  await page.close().catch(() => {});
}

async function tryButtons(context, url, path, result) {
  if (result.buttons.length >= 30 || left() < 30000) return;
  const page = await context.newPage(), log = watch(page);
  try {
    await page.goto(url, { waitUntil: 'load' });
    const buttons = page.locator('button:visible:not(form button), [role=button]:visible:not(form [role=button])');
    const count = Math.min(await buttons.count(), 8);
    for (let i = 0; i < count && left() > 20000; i++) {
      const button = buttons.nth(i);
      const text = (await button.textContent({ timeout: 2000 }).catch(() => '') || '').trim().slice(0, 60);
      const label = await button.getAttribute('aria-label', { timeout: 2000 }).catch(() => '') || '';
      if (risky(`${text} ${label}`)) { result.skipped.push(`button "${text || label}" on ${path}`); continue; }
      const before = log.errors.length;
      const problem = await button.click({ timeout: 3000 }).then(() => '', e => String(e.message).split('\n')[0].slice(0, 200));
      await page.waitForTimeout(300);
      result.buttons.push({ path, text: text || label, problem, errors: log.errors.slice(before) });
      if (clean(page.url()) !== path) await page.goto(url, { waitUntil: 'load' });
    }
  } catch { /* the page itself was already reported by the crawl */ }
  await page.close().catch(() => {});
}

main().then(result => fs.writeFileSync(`${WORK}/result.json`,
  JSON.stringify(result, (_, value) => typeof value === 'string' ? mask(value) : value)), error => {
  console.error(mask(String(error.stack || error)));
  process.exit(1);
});
