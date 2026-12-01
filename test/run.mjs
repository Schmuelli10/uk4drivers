// End-to-end tests: runs the real Worker against an in-memory SQLite "D1" and a fake Stripe.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import worker from '../src/index.js';
import { signingString } from '../src/licence.js';

// ---------- fake D1 ----------
function makeD1() {
  const db = new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  const stmt = (sql, args = []) => ({
    sql, args,
    bind: (...a) => stmt(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => { const r = db.prepare(sql).run(...args); return { meta: { changes: Number(r.changes) } }; },
  });
  return {
    raw: db,
    prepare: (sql) => stmt(sql),
    batch: async (list) => { db.exec('BEGIN'); try { const out = []; for (const s of list) out.push(await s.run()); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; } },
  };
}

// ---------- fake Stripe ----------
const stripeCalls = [];
let fakeSession = null;
globalThis.fetch = async (url, opts = {}) => {
  url = String(url);
  stripeCalls.push({ url, opts });
  if (url.startsWith('https://api.stripe.com/v1/checkout/sessions') && opts.method === 'POST') {
    return new Response(JSON.stringify({ id: 'cs_test_abc1234567', url: 'https://checkout.stripe.com/pay/cs_test_abc1234567' }), { status: 200 });
  }
  if (url.startsWith('https://api.stripe.com/v1/checkout/sessions/')) {
    return new Response(JSON.stringify(fakeSession), { status: 200 });
  }
  if (url.startsWith('https://api.resend.com')) return new Response('{}', { status: 200 });
  throw new Error('unexpected fetch ' + url);
};

const env = {
  DB: makeD1(),
  ASSETS: { fetch: async () => new Response('static', { status: 200 }) },
  SITE_URL: 'https://uk4drivers.co.uk',
  CANONICAL_HOST: 'uk4drivers.co.uk',
  STRIPE_SECRET_KEY: 'sk_test_x',
  STRIPE_WEBHOOK_SECRET: 'whsec_testsecret',
  LICENCE_SIGNING_SECRET: 'sign-secret-123',
  ADMIN_PASSWORD: 'correct horse',
  ADMIN_SESSION_SECRET: 'sess-secret',
  RESEND_API_KEY: 're_x', EMAIL_FROM: 'uk4drivers <licences@uk4drivers.co.uk>', CONTACT_TO: 'owner@example.com',
};

const BASE = 'https://uk4drivers.co.uk';
const call = (path, init) => worker.fetch(new Request(BASE + path, init), env);
const check = async (body) => (await call('/api/v1/check', { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' } })).json();
const verifySig = (r) => createHmac('sha256', env.LICENCE_SIGNING_SECRET).update(signingString(r.mac, r.nonce, r.ts, r.products)).digest('hex') === r.sig;

let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log('  ✓ ' + name); };

const MAC_A = '00:0F:FF:11:22:33', MAC_B = '000FFF445566';

console.log('Licence API');
await test('new controller gets a 14-day trial, signed', async () => {
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh1', host: 'EA1', project: 'Smith House', version: '1.0', products: ['hive'] });
  assert.equal(r.ok, true);
  assert.equal(r.mac, '000FFF112233');
  assert.deepEqual(r.products.hive, { state: 'trial', days_left: 14 });
  assert.ok(verifySig(r), 'signature must verify');
});
await test('reinstalling does not reset the trial; expires after 14 days', async () => {
  env.DB.raw.prepare('UPDATE trials SET started_at = started_at - 15*86400').run();
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh2', products: ['hive'] });
  assert.deepEqual(r.products.hive, { state: 'expired', days_left: 0 });
});
await test('tampered response fails signature check', async () => {
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh3', products: ['hive'] });
  r.products.hive.state = 'licensed';
  assert.equal(verifySig(r), false);
});
await test('rejects bad input', async () => {
  assert.equal((await check({ mac: 'nope', nonce: 'abcdefgh' })).ok, false);
  assert.equal((await check({ mac: MAC_A, nonce: 'x' })).ok, false);
});

console.log('Stripe');
await test('Buy button redirects to Stripe with £79 GBP, adjustable quantity', async () => {
  const fd = new FormData(); fd.set('product', 'hive');
  const res = await call('/api/checkout', { method: 'POST', body: fd });
  assert.equal(res.status, 303);
  assert.match(res.headers.get('location'), /checkout\.stripe\.com/);
  const sent = new URLSearchParams(stripeCalls.at(-1).opts.body);
  assert.equal(sent.get('line_items[0][price_data][currency]'), 'gbp');
  assert.equal(sent.get('line_items[0][price_data][unit_amount]'), '7900');
  assert.equal(sent.get('metadata[product_code]'), 'hive');
  assert.match(sent.get('success_url'), /\{CHECKOUT_SESSION_ID\}/);
});
await test('unknown product rejected', async () => {
  const fd = new FormData(); fd.set('product', 'nothing');
  assert.equal((await call('/api/checkout', { method: 'POST', body: fd })).status, 400);
});

const webhook = (payload, secret = env.STRIPE_WEBHOOK_SECRET, t = Math.floor(Date.now() / 1000)) => {
  const sig = createHmac('sha256', secret).update(`${t}.${payload}`).digest('hex');
  return call('/api/stripe/webhook', { method: 'POST', body: payload, headers: { 'stripe-signature': `t=${t},v1=${sig}` } });
};
fakeSession = {
  id: 'cs_test_paid000001', payment_status: 'paid', amount_total: 15800, metadata: { product_code: 'hive' },
  customer_details: { email: 'installer@example.co.uk', name: 'Jo Bloggs' }, line_items: { data: [{ quantity: 2 }] },
};
const event = JSON.stringify({ type: 'checkout.session.completed', data: { object: { id: 'cs_test_paid000001' } } });

await test('webhook with bad signature rejected', async () => {
  assert.equal((await webhook(event, 'whsec_wrong')).status, 400);
  assert.equal((await webhook(event, undefined, 1000)).status, 400); // too old
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) n FROM licences').get().n, 0);
});
await test('paid webhook issues 2 keys (qty 2) and emails them', async () => {
  assert.equal((await webhook(event)).status, 200);
  const rows = env.DB.raw.prepare('SELECT * FROM licences').all();
  assert.equal(rows.length, 2);
  assert.match(rows[0].licence_key, /^UK4-[2-9A-Z]{5}-[2-9A-Z]{5}-[2-9A-Z]{5}-[2-9A-Z]{5}$/);
  assert.equal(rows[0].amount_pence, 7900);
  assert.ok(stripeCalls.some((c) => c.url.includes('resend.com')));
});
await test('repeated webhook does not double-issue', async () => {
  await webhook(event); await webhook(event);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) n FROM licences').get().n, 2);
});
let keys;
await test('success page lookup returns the keys', async () => {
  const d = await (await call('/api/order?session_id=cs_test_paid000001')).json();
  assert.equal(d.status, 'ready'); assert.equal(d.keys.length, 2); keys = d.keys;
});
await test('unpaid session issues nothing', async () => {
  fakeSession = { ...fakeSession, id: 'cs_test_unpaid0001', payment_status: 'unpaid' };
  const d = await (await call('/api/order?session_id=cs_test_unpaid0001')).json();
  assert.equal(d.status, 'unpaid');
});

console.log('Activation');
await test('entering a key on controller A activates it (key typed in lower case with spaces)', async () => {
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh4', project: 'Smith House', keys: [' ' + keys[0].toLowerCase() + ' '], products: ['hive'] });
  assert.deepEqual(r.products.hive, { state: 'licensed', days_left: 0 });
  assert.equal(r.keys[keys[0]].result, 'active_here');
  assert.ok(verifySig(r));
});
await test('stays licensed on later checks without re-sending the key', async () => {
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh5', products: ['hive'] });
  assert.equal(r.products.hive.state, 'licensed');
});
await test('same key on controller B is refused; B gets its own trial', async () => {
  const r = await check({ mac: MAC_B, nonce: 'abcdefgh6', keys: [keys[0]], products: ['hive'] });
  assert.equal(r.keys[keys[0]].result, 'in_use_elsewhere');
  assert.equal(r.products.hive.state, 'trial');
});
await test('invalid key reported', async () => {
  const r = await check({ mac: MAC_B, nonce: 'abcdefgh7', keys: ['UK4-AAAAA-AAAAA-AAAAA-AAAAA', 'rubbish'], products: [] });
  assert.equal(r.keys['UK4-AAAAA-AAAAA-AAAAA-AAAAA'].result, 'invalid');
  assert.equal(r.keys['rubbish'].result, 'invalid');
});
await test('Pyronix on same controller is tracked separately (trial)', async () => {
  const r = await check({ mac: MAC_A, nonce: 'abcdefgh8', products: ['hive', 'pyronix'] });
  assert.equal(r.products.hive.state, 'licensed');
  assert.equal(r.products.pyronix.state, 'trial');
});

console.log('Admin portal');
let cookie;
await test('admin pages need login', async () => {
  const res = await call('/admin/licences');
  assert.equal(res.status, 303); assert.equal(res.headers.get('location'), '/admin/login');
});
await test('wrong password refused, right password logs in', async () => {
  const bad = new FormData(); bad.set('password', 'nope');
  assert.match(await (await call('/admin/login', { method: 'POST', body: bad })).text(), /Wrong password/);
  const good = new FormData(); good.set('password', 'correct horse');
  const res = await call('/admin/login', { method: 'POST', body: good });
  assert.equal(res.status, 303);
  cookie = res.headers.get('set-cookie').split(';')[0];
});
const admin = (path, init = {}) => call(path, { ...init, headers: { cookie, ...(init.headers || {}) } });
await test('every admin page renders', async () => {
  for (const p of ['/admin', '/admin/licences', '/admin/licences?q=Jo', '/admin/customers', '/admin/trials', '/admin/issue', '/admin/products', '/admin/licence/1']) {
    const res = await admin(p);
    assert.equal(res.status, 200, p);
    const t = await res.text();
    assert.ok(!t.includes('undefined'), p + ' shows undefined');
  }
  const lic = await (await admin('/admin/licences')).text();
  assert.ok(lic.includes('Smith House') && lic.includes('installer@example.co.uk'));
  const dash = await (await admin('/admin')).text();
  assert.ok(dash.includes('£158.00'));
});
await test('revoke stops the driver; reinstate restores it', async () => {
  const id = env.DB.raw.prepare('SELECT id FROM licences WHERE licence_key=?').get(keys[0]).id;
  await admin(`/admin/licence/${id}/revoke`, { method: 'POST' });
  assert.equal((await check({ mac: MAC_A, nonce: 'abcdefgh9', products: ['hive'] })).products.hive.state, 'revoked');
  await admin(`/admin/licence/${id}/reinstate`, { method: 'POST' });
  assert.equal((await check({ mac: MAC_A, nonce: 'abcdefgh10', products: ['hive'] })).products.hive.state, 'licensed');
});
await test('release lets the key move to controller B', async () => {
  const id = env.DB.raw.prepare('SELECT id FROM licences WHERE licence_key=?').get(keys[0]).id;
  await admin(`/admin/licence/${id}/unbind`, { method: 'POST' });
  const r = await check({ mac: MAC_B, nonce: 'abcdefgh11', keys: [keys[0]], products: ['hive'] });
  assert.equal(r.products.hive.state, 'licensed');
});
await test('manual licence issue (beta tester)', async () => {
  const fd = new FormData(); fd.set('product', 'pyronix'); fd.set('qty', '1'); fd.set('name', 'Beta Tester'); fd.set('notes', 'beta');
  const t = await (await admin('/admin/issue', { method: 'POST', body: fd })).text();
  assert.match(t, /UK4-[2-9A-Z]{5}/);
});
await test('extend trial', async () => {
  env.DB.raw.prepare("UPDATE trials SET started_at = started_at - 20*86400 WHERE product_code='pyronix'").run();
  assert.equal((await check({ mac: MAC_A, nonce: 'abcdefgh12', products: ['pyronix'] })).products.pyronix.state, 'expired');
  const fd = new FormData(); fd.set('mac', '000FFF112233'); fd.set('product', 'pyronix'); fd.set('action', 'extend'); fd.set('days', '10');
  await admin('/admin/trials', { method: 'POST', body: fd });
  assert.equal((await check({ mac: MAC_A, nonce: 'abcdefgh13', products: ['pyronix'] })).products.pyronix.state, 'trial');
});
await test('end a trial now, and delete a trial record', async () => {
  const post = (action) => { const fd = new FormData(); fd.set('mac', '000FFF445566'); fd.set('product', 'hive'); fd.set('action', action); return admin('/admin/trials', { method: 'POST', body: fd }); };
  // controller B has a hive trial from earlier tests (or a licence) – use pyronix on a fresh controller instead
  await check({ mac: '000FFF990011', nonce: 'trialtest1', products: ['pyronix'] });
  const post2 = (action) => { const fd = new FormData(); fd.set('mac', '000FFF990011'); fd.set('product', 'pyronix'); fd.set('action', action); return admin('/admin/trials', { method: 'POST', body: fd }); };
  assert.ok((await (await admin('/admin/trials')).text()).includes('End trial now'));
  await post2('end');
  assert.equal((await check({ mac: '000FFF990011', nonce: 'trialtest2', products: ['pyronix'] })).products.pyronix.state, 'expired');
  await post2('delete');
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM trials WHERE controller_mac='000FFF990011'").get().n, 0);
});
await test('cross-site POST blocked', async () => {
  const res = await admin('/admin/licence/1/revoke', { method: 'POST', headers: { origin: 'https://evil.example' } });
  assert.equal(res.status, 403);
});
await test('add a new driver product (e.g. Ring)', async () => {
  const fd = new FormData(); fd.set('code', 'Ring'); fd.set('name', 'Ring Doorbell'); fd.set('price', '79'); fd.set('trial_days', '14'); fd.set('active', '1');
  await admin('/admin/products', { method: 'POST', body: fd });
  assert.equal(env.DB.raw.prepare("SELECT price_pence FROM products WHERE code='ring'").get().price_pence, 7900);
});

console.log('Project codes');
const MAC_C = '000FFF778899';
let pcode;
await test('controller gets a stable project code', async () => {
  const a = await check({ mac: MAC_C, nonce: 'pcodetest1', project: 'Jones House', products: ['hive'] });
  assert.match(a.project_code, /^[2-9A-Z]{4}-[2-9A-Z]{4}$/);
  const b = await check({ mac: MAC_C, nonce: 'pcodetest2', products: ['hive'] });
  assert.equal(b.project_code, a.project_code); pcode = a.project_code;
  assert.equal(a.products.hive.state, 'trial');
});
await test('Buy form passes the project code to Stripe', async () => {
  const fd = new FormData(); fd.set('product', 'hive'); fd.set('project_code', pcode.toLowerCase().replace('-', ' '));
  await call('/api/checkout', { method: 'POST', body: fd });
  const sent = new URLSearchParams(stripeCalls.at(-1).opts.body);
  assert.equal(sent.get('custom_fields[0][key]'), 'project_code');
  assert.equal(sent.get('custom_fields[0][text][default_value]'), pcode);
});
await test('paying with a project code licenses that controller with no key entered', async () => {
  fakeSession = { id: 'cs_test_pcode00001', payment_status: 'paid', amount_total: 7900, metadata: { product_code: 'hive' },
    customer_details: { email: 'jones@example.co.uk', name: 'Al Jones' }, line_items: { data: [{ quantity: 1 }] },
    custom_fields: [{ key: 'project_code', text: { value: pcode.toLowerCase() } }] };
  const d = await (await call('/api/order?session_id=cs_test_pcode00001')).json();
  assert.equal(d.project.ok, true); assert.equal(d.project.code, pcode); assert.equal(d.project.name, 'Jones House');
  const r = await check({ mac: MAC_C, nonce: 'pcodetest3', products: ['hive'] });
  assert.equal(r.products.hive.state, 'licensed'); assert.ok(verifySig(r));
  const again = await (await call('/api/order?session_id=cs_test_pcode00001')).json();
  assert.equal(again.project.code, pcode);
});
await test('licence bought for a project shows even before the driver registers', async () => {
  const r = await check({ mac: MAC_C, nonce: 'pcodetest4', products: [] });
  assert.equal(r.products.hive.state, 'licensed');
});
await test('unknown project code: key issued but not linked', async () => {
  fakeSession = { ...fakeSession, id: 'cs_test_pcode00002', custom_fields: [{ key: 'project_code', text: { value: 'ZZZZ-ZZZZ' } }] };
  const d = await (await call('/api/order?session_id=cs_test_pcode00002')).json();
  assert.equal(d.project.ok, false); assert.equal(d.keys.length, 1);
  assert.equal(env.DB.raw.prepare('SELECT controller_mac FROM licences WHERE licence_key=?').get(d.keys[0]).controller_mac, null);
});
await test('admin can move a licence to a project code', async () => {
  const id = env.DB.raw.prepare("SELECT id FROM licences WHERE stripe_session_id='cs_test_pcode00002'").get().id;
  const fd = new FormData(); fd.set('project_code', pcode);
  await admin(`/admin/licence/${id}/assign`, { method: 'POST', body: fd });
  assert.equal(env.DB.raw.prepare('SELECT controller_mac FROM licences WHERE id=?').get(id).controller_mac, MAC_C);
  const t = await (await admin('/admin/licences?q=' + pcode)).text();
  assert.ok(t.includes(pcode));
});

const activate = (k, c) => { const fd = new FormData(); fd.set('licence_key', k); fd.set('project_code', c); return call('/api/activate', { method: 'POST', body: fd }); };
await test('Activate page: key bought without a code links to a project', async () => {
  fakeSession = { id: 'cs_test_nocode0001', payment_status: 'paid', amount_total: 7900, metadata: { product_code: 'pyronix' },
    customer_details: { email: 'x@example.co.uk', name: 'X' }, line_items: { data: [{ quantity: 1 }] } };
  const d = await (await call('/api/order?session_id=cs_test_nocode0001')).json();
  assert.equal(d.project, null);
  const r = await (await activate(d.keys[0].toLowerCase(), pcode.replace('-', ''))).json();
  assert.equal(r.ok, true);
  assert.equal((await check({ mac: MAC_C, nonce: 'pcodetest5', products: ['pyronix'] })).products.pyronix.state, 'licensed');
  assert.equal((await (await activate(d.keys[0], pcode)).json()).already, true);
});
await test('Activate page refuses bad keys, wrong codes and keys used elsewhere', async () => {
  assert.equal((await activate('nonsense', pcode)).status, 400);
  assert.equal((await activate('UK4-AAAAA-AAAAA-AAAAA-AAAAA', pcode)).status, 400);
  assert.match((await (await activate(keys[0], pcode)).json()).error, /another controller/);
});

await test('admin: delete sandbox test purchases only', async () => {
  // a live purchase that must survive
  fakeSession = { id: 'cs_live_realsale001', payment_status: 'paid', amount_total: 7900, metadata: { product_code: 'hive' },
    customer_details: { email: 'real@example.co.uk', name: 'Real' }, line_items: { data: [{ quantity: 1 }] } };
  await call('/api/order?session_id=cs_live_realsale001');
  const dash = await (await admin('/admin')).text();
  assert.match(dash, /Delete test purchases/);
  const res = await admin('/admin/cleanup-test', { method: 'POST' });
  assert.equal(res.status, 303);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM licences WHERE stripe_session_id LIKE 'cs_test_%'").get().n, 0);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM orders WHERE stripe_session_id LIKE 'cs_test_%'").get().n, 0);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM licences WHERE stripe_session_id = 'cs_live_realsale001'").get().n, 1);
  assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM licences WHERE source='manual'").get().n > 0, true);
  assert.doesNotMatch(await (await admin('/admin')).text(), /Delete test purchases/);
});
await test('admin: issue a free licence straight to a project code; delete a licence', async () => {
  const fd = new FormData(); fd.set('product', 'pyronix'); fd.set('qty', '1'); fd.set('name', 'Me'); fd.set('project_code', pcode);
  const t = await (await admin('/admin/issue', { method: 'POST', body: fd })).text();
  assert.match(t, /linked to project/);
  const id = env.DB.raw.prepare("SELECT id FROM licences WHERE customer_name='Me'").get().id;
  await admin(`/admin/licence/${id}/delete`, { method: 'POST' });
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) n FROM licences WHERE id=?').get(id).n, 0);
});

console.log('Contact form');
const contact = (fields) => { const fd = new FormData(); for (const [k, v] of Object.entries(fields)) fd.set(k, v); return call('/api/contact', { method: 'POST', body: fd }); };
await test('valid message is saved and emailed to the owner (reply-to = sender)', async () => {
  const before = stripeCalls.length;
  const r = await (await contact({ name: 'Jo', email: 'jo@example.co.uk', topic: 'Licence help', licence_key: 'UK4-ABCDE-ABCDE-ABCDE-ABCDE', message: 'My controller died, please move my licence.' })).json();
  assert.equal(r.ok, true);
  const mail = stripeCalls.slice(before).find((c) => c.url.includes('resend.com'));
  const body = JSON.parse(mail.opts.body);
  assert.deepEqual(body.to, ['owner@example.com']); assert.equal(body.reply_to, 'jo@example.co.uk');
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) n FROM messages').get().n, 1);
});
await test('bad input refused; honeypot silently dropped', async () => {
  assert.equal((await contact({ name: '', email: 'x', message: 'hi' })).status, 400);
  assert.equal((await (await contact({ name: 'Bot', email: 'b@b.com', message: 'spam spam', website: 'http://spam' })).json()).ok, true);
  assert.equal(env.DB.raw.prepare('SELECT COUNT(*) n FROM messages').get().n, 1);
});
await test('rate limited after 5 an hour', async () => {
  for (let i = 0; i < 4; i++) await contact({ name: 'A', email: 'a@a.com', message: 'hello there ' + i });
  assert.equal((await contact({ name: 'A', email: 'a@a.com', message: 'one too many' })).status, 429);
});
await test('admin Messages page lists it and can mark done', async () => {
  const t = await (await admin('/admin/messages')).text();
  assert.ok(t.includes('My controller died') && t.includes('UK4-ABCDE-ABCDE-ABCDE-ABCDE'));
  const fd = new FormData(); fd.set('id', '1'); fd.set('action', 'done');
  await admin('/admin/messages', { method: 'POST', body: fd });
  assert.equal(env.DB.raw.prepare('SELECT handled FROM messages WHERE id=1').get().handled, 1);
  assert.equal((await admin('/admin')).status, 200);
});

console.log('Site');
await test('www redirects to main domain; static pages served', async () => {
  const r = await worker.fetch(new Request('https://www.uk4drivers.co.uk/x'), env);
  assert.equal(r.status, 301);
  assert.equal(await (await call('/')).text(), 'static');
});


console.log('Dealer subscription');
{
  const prevFetch = globalThis.fetch;
  const emails = [];
  let fakeSub = null;
  const checkoutBodies = [];
  globalThis.fetch = async (url, opts = {}) => {
    url = String(url);
    if (url === 'https://api.stripe.com/v1/customers' && opts.method === 'POST') return new Response(JSON.stringify({ id: 'cus_dealer1' }), { status: 200 });
    if (url === 'https://api.stripe.com/v1/checkout/sessions' && opts.method === 'POST' && String(opts.body).includes('mode=subscription')) {
      checkoutBodies.push(new URLSearchParams(opts.body));
      return new Response(JSON.stringify({ id: 'cs_test_sub0000001', url: 'https://checkout.stripe.com/pay/cs_test_sub0000001' }), { status: 200 });
    }
    if (url.startsWith('https://api.stripe.com/v1/checkout/sessions/cs_test_sub')) return new Response(JSON.stringify({ id: 'cs_test_sub0000001', mode: 'subscription', client_reference_id: '1', subscription: 'sub_1', customer: 'cus_dealer1' }), { status: 200 });
    if (url.startsWith('https://api.stripe.com/v1/subscriptions/')) return new Response(JSON.stringify(fakeSub), { status: 200 });
    if (url === 'https://api.stripe.com/v1/billing_portal/sessions') return new Response(JSON.stringify({ url: 'https://billing.stripe.com/p/session_x' }), { status: 200 });
    if (url.startsWith('https://api.resend.com')) { emails.push(JSON.parse(opts.body)); return new Response('{}', { status: 200 }); }
    return prevFetch(url, opts);
  };
  const T = Math.floor(Date.now() / 1000);
  const form = (o) => { const fd = new FormData(); for (const [k, v] of Object.entries(o)) fd.set(k, v); return fd; };
  const as = (ck) => (path, init = {}) => call(path, { ...init, headers: { cookie: ck, ...(init.headers || {}) } });
  let dealerCookie;
  const codeFor = (to) => { const m = [...emails].reverse().find((e) => e.to[0] === to); return m && m.subject.match(/^(\d{6}) is your uk4drivers verification code$/)?.[1]; };
  const verify = async (ck, to) => as(ck)('/account/verify', { method: 'POST', body: form({ code: codeFor(to) }) });
  const MAC_D = '000FFFDDDD01', MAC_E = '000FFFDDDD02';
  env.DB.raw.prepare('UPDATE products SET created_at = ?').run(T - 100 * 86400);

  await test('account pages need sign-in', async () => {
    const r = await call('/account');
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/account/login');
    assert.equal((await call('/account/login')).status, 200);
  });
  await test('sign-up checks input, creates account and signs in', async () => {
    let r = await call('/account/signup', { method: 'POST', body: form({ name: 'Rob', company: 'RJK Multiroom', email: 'rob@rjk.example', password: 'short', terms: '1' }) });
    assert.equal(r.status, 400); assert.match(await r.text(), /at least 10 characters/);
    r = await call('/account/signup', { method: 'POST', body: form({ name: 'Rob', company: 'RJK Multiroom', email: 'Rob@RJK.example', password: 'longenough-pw', terms: '1' }) });
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/account/verify');
    dealerCookie = r.headers.get('set-cookie').split(';')[0];
    assert.match(r.headers.get('set-cookie'), /HttpOnly; Secure; SameSite=Lax/);
    const row = env.DB.raw.prepare('SELECT * FROM dealers WHERE email = ?').get('rob@rjk.example');
    assert.ok(row && row.pass.startsWith('pbkdf2$100000$') && !row.pass.includes('longenough'));
    r = await call('/account/signup', { method: 'POST', body: form({ name: 'X', company: 'Y', email: 'rob@rjk.example', password: 'longenough-pw', terms: '1' }) });
    assert.match(await r.text(), /already an account/);
  });
  const me = () => as(dealerCookie);
  await test('email must be verified with the emailed code before the account works', async () => {
    const code = codeFor('rob@rjk.example');
    assert.match(code, /^\d{6}$/, 'code emailed');
    let r = await me()('/account');
    assert.equal(r.headers.get('location'), '/account/verify', 'dashboard blocked');
    r = await me()('/account/subscribe', { method: 'POST', body: form({ plan: 'monthly' }) });
    assert.equal(r.headers.get('location'), '/account/verify', 'subscribe blocked');
    assert.match(await (await me()('/account/verify')).text(), /rob@rjk\.example/);
    const wrong = code === '000000' ? '111111' : '000000';
    r = await me()('/account/verify', { method: 'POST', body: form({ code: wrong }) });
    assert.equal(r.status, 400); assert.match(await r.text(), /4 tries left/);
    r = await me()('/account/verify/resend', { method: 'POST' });
    assert.equal(r.status, 429, 'resend needs a minute');
    r = await me()('/account/verify', { method: 'POST', body: form({ code: code.slice(0, 3) + ' ' + code.slice(3) }) });
    assert.equal(r.headers.get('location'), '/account?new=1');
    assert.ok(env.DB.raw.prepare('SELECT email_verified_at FROM dealers WHERE email = ?').get('rob@rjk.example').email_verified_at);
    assert.equal((await me()('/account')).status, 200);
    assert.equal((await me()('/account/verify')).headers.get('location'), '/account');
  });
  await test('verification: five wrong tries use the code up; wrong email can be changed', async () => {
    let r = await call('/account/signup', { method: 'POST', body: form({ name: 'Typo', company: 'T Ltd', email: 'typo@x.example', password: 'longenough-pw', terms: '1' }) });
    const t = as(r.headers.get('set-cookie').split(';')[0]);
    const good = codeFor('typo@x.example');
    const bad = good === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) await t('/account/verify', { method: 'POST', body: form({ code: bad }) });
    r = await t('/account/verify', { method: 'POST', body: form({ code: good }) });
    assert.match(await r.text(), /expired/, 'used-up code refused');
    env.DB.raw.prepare('UPDATE dealer_verify SET sent_at = sent_at - 120').run();
    r = await t('/account/verify/email', { method: 'POST', body: form({ email: 'right@x.example' }) });
    assert.match(await r.text(), /Email changed/);
    r = await t('/account/verify', { method: 'POST', body: form({ code: codeFor('right@x.example') }) });
    assert.equal(r.headers.get('location'), '/account?new=1');
    assert.equal(env.DB.raw.prepare("SELECT COUNT(*) n FROM dealers WHERE email = 'right@x.example' AND email_verified_at IS NOT NULL").get().n, 1);
  });
  await test('an unverified sign-up over a day old frees its email', async () => {
    await call('/account/signup', { method: 'POST', body: form({ name: 'Squat', company: 'S', email: 'owner@x.example', password: 'longenough-pw', terms: '1' }) });
    env.DB.raw.prepare("UPDATE dealers SET created_at = created_at - 2*86400 WHERE email = 'owner@x.example'").run();
    const r = await call('/account/signup', { method: 'POST', body: form({ name: 'Owner', company: 'O', email: 'owner@x.example', password: 'longenough-pw', terms: '1' }) });
    assert.equal(r.headers.get('location'), '/account/verify');
    assert.equal(env.DB.raw.prepare("SELECT name FROM dealers WHERE email = 'owner@x.example'").get().name, 'Owner');
  });
  await test('unsubscribed dealer sees plans and cannot add projects', async () => {
    const t = await (await me()('/account')).text();
    assert.match(t, /Not subscribed/); assert.match(t, /£25 <span>a month/); assert.match(t, /£250 <span>a year/);
    const r = await me()('/account/projects', { method: 'POST', body: form({ project_code: 'AAAA-BBBB', customer_name: 'Smith' }) });
    assert.match(await r.text(), /isn.t active/);
  });
  await test('subscribe opens Stripe Checkout in subscription mode (£25 monthly)', async () => {
    const r = await me()('/account/subscribe', { method: 'POST', body: form({ plan: 'monthly' }) });
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), 'https://checkout.stripe.com/pay/cs_test_sub0000001');
    const b = checkoutBodies.at(-1);
    assert.equal(b.get('mode'), 'subscription'); assert.equal(b.get('customer'), 'cus_dealer1');
    assert.equal(b.get('line_items[0][price_data][unit_amount]'), '2500');
    assert.equal(b.get('line_items[0][price_data][recurring][interval]'), 'month');
    assert.equal(b.get('subscription_data[metadata][dealer_id]'), '1');
  });
  await test('subscription webhook activates the dealer', async () => {
    fakeSub = { id: 'sub_1', status: 'active', customer: 'cus_dealer1', metadata: { dealer_id: '1' }, cancel_at_period_end: false,
      items: { data: [{ current_period_end: T + 30 * 86400, price: { recurring: { interval: 'month' } } }] } };
    const ev = JSON.stringify({ type: 'customer.subscription.created', data: { object: { id: 'sub_1', customer: 'cus_dealer1' } } });
    assert.equal((await webhook(ev)).status, 200);
    const d = env.DB.raw.prepare('SELECT * FROM dealers WHERE id = 1').get();
    assert.equal(d.sub_status, 'active'); assert.equal(d.paid_through, T + 30 * 86400); assert.equal(d.plan, 'monthly');
    assert.ok(emails.some((e) => /New dealer subscription/.test(e.subject)), 'owner told about new dealer');
    const t = await (await me()('/account')).text();
    assert.match(t, /Subscription active/); assert.match(t, /Manage billing/);
  });
  await test('return from Checkout syncs too', async () => {
    const r = await me()('/account/subscribed?session_id=cs_test_sub0000001');
    assert.equal(r.headers.get('location'), '/account?welcome=1');
  });
  let codeD;
  await test('adding a project licenses every driver on that controller', async () => {
    const first = await check({ mac: MAC_D, nonce: 'dealer0001', products: ['hive', 'pyronix'] });
    assert.equal(first.products.hive.state, 'trial');
    codeD = first.project_code;
    let r = await me()('/account/projects', { method: 'POST', body: form({ project_code: 'ZZZZ-ZZZZ', customer_name: 'Nobody' }) });
    assert.match(await r.text(), /haven.t seen a controller/);
    r = await me()('/account/projects', { method: 'POST', body: form({ project_code: codeD.toLowerCase().replace('-', ''), customer_name: 'Mr & Mrs Smith', site_address: '1 High St' }) });
    assert.equal(r.status, 303);
    const after = await check({ mac: MAC_D, nonce: 'dealer0002', products: ['hive', 'pyronix'] });
    assert.deepEqual(after.products, { hive: { state: 'licensed', days_left: 0 }, pyronix: { state: 'licensed', days_left: 0 } });
    assert.ok(verifySig(after));
    const t = await (await me()('/account')).text();
    assert.match(t, /Mr &amp; Mrs Smith/); assert.match(t, new RegExp(codeD));
  });
  await test('a project can only belong to one dealer; others cannot see it', async () => {
    env.DB.raw.prepare("DELETE FROM events WHERE kind = 'dealer_signup'").run();
    let r = await call('/account/signup', { method: 'POST', body: form({ name: 'Other', company: 'Other AV', email: 'other@av.example', password: 'another-password', terms: '1' }) });
    const otherCk = r.headers.get('set-cookie').split(';')[0];
    await verify(otherCk, 'other@av.example');
    const other = as(otherCk);
    env.DB.raw.prepare('UPDATE dealers SET comp_until = ? WHERE email = ?').run(T + 86400 * 30, 'other@av.example');
    r = await other('/account/projects', { method: 'POST', body: form({ project_code: codeD, customer_name: 'Steal' }) });
    assert.match(await r.text(), /linked to another dealer/);
    r = await other('/account/projects/1');
    assert.equal(r.status, 303);
    assert.match(await (await other('/account')).text(), /Free dealer access/);
  });
  await test('edit customer details', async () => {
    await me()('/account/projects/1', { method: 'POST', body: form({ customer_name: 'The Smiths', customer_phone: '01234' }) });
    assert.equal(env.DB.raw.prepare('SELECT customer_name FROM dealer_projects WHERE id = 1').get().customer_name, 'The Smiths');
    assert.match(await (await me()('/account/projects/1')).text(), /The Smiths/);
  });
  await test('billing portal link', async () => {
    const r = await me()('/account/billing', { method: 'POST' });
    assert.equal(r.headers.get('location'), 'https://billing.stripe.com/p/session_x');
  });
  await test('after cancelling, projects stay licensed for drivers released before the end', async () => {
    fakeSub = { ...fakeSub, status: 'canceled', ended_at: T - 5 * 86400 };
    await webhook(JSON.stringify({ type: 'customer.subscription.deleted', data: { object: { id: 'sub_1', customer: 'cus_dealer1' } } }));
    const d = env.DB.raw.prepare('SELECT * FROM dealers WHERE id = 1').get();
    assert.equal(d.sub_status, 'canceled'); assert.equal(d.paid_through, T - 5 * 86400);
    env.DB.raw.prepare("INSERT INTO products (code, name, price_pence, active, trial_days, created_at) VALUES ('newdrv', 'New Driver', 7900, 1, 14, ?)").run(T);
    const r = await check({ mac: MAC_D, nonce: 'dealer0003', products: ['hive', 'newdrv'] });
    assert.equal(r.products.hive.state, 'licensed');
    assert.equal(r.products.newdrv.state, 'trial');
    const t = await (await me()('/account')).text();
    assert.match(t, /Subscription ended/);
    const add = await me()('/account/projects', { method: 'POST', body: form({ project_code: 'AAAA-BBBB', customer_name: 'X' }) });
    assert.match(await add.text(), /isn.t active/);
  });
  await test('removing a project ends its cover', async () => {
    await me()('/account/projects/1/remove', { method: 'POST' });
    const r = await check({ mac: MAC_D, nonce: 'dealer0004', products: ['hive'] });
    assert.equal(r.products.hive.state, 'trial'); // back to its own trial (started at the first check)
  });
  await test('sign in, wrong password, sign out', async () => {
    let r = await call('/account/login', { method: 'POST', body: form({ email: 'rob@rjk.example', password: 'wrong-password' }) });
    assert.match(await r.text(), /don.t match/);
    r = await call('/account/login', { method: 'POST', body: form({ email: 'ROB@rjk.example', password: 'longenough-pw' }) });
    assert.equal(r.status, 303);
    const ck = r.headers.get('set-cookie').split(';')[0];
    await as(ck)('/account/logout', { method: 'POST' });
    assert.equal((await as(ck)('/account')).status, 303);
  });
  await test('password reset by email link', async () => {
    emails.length = 0;
    await call('/account/forgot', { method: 'POST', body: form({ email: 'rob@rjk.example' }) });
    const link = emails[0].html.match(/https:\/\/uk4drivers\.co\.uk\/account\/reset\?token=([0-9a-f]{64})/);
    assert.ok(link);
    await call('/account/forgot', { method: 'POST', body: form({ email: 'nobody@x.example' }) });
    assert.equal(emails.length, 1, 'no email for unknown address');
    let r = await call('/account/reset', { method: 'POST', body: form({ token: link[1], password: 'brand-new-password' }) });
    assert.equal(r.headers.get('location'), '/account/login?reset=1');
    assert.equal((await me()('/account')).status, 303, 'old sessions signed out');
    r = await call('/account/reset', { method: 'POST', body: form({ token: link[1], password: 'again-new-password' }) });
    assert.match(await r.text(), /expired or has already been used/);
    r = await call('/account/login', { method: 'POST', body: form({ email: 'rob@rjk.example', password: 'brand-new-password' }) });
    assert.equal(r.status, 303);
  });
  await test('cross-site form posts refused', async () => {
    const r = await call('/account/login', { method: 'POST', body: form({ email: 'a', password: 'b' }), headers: { origin: 'https://evil.example' } });
    assert.equal(r.status, 403);
  });
  await test('admin sees dealers and can give free access or block', async () => {
    assert.match(await (await admin('/admin/dealers')).text(), /RJK Multiroom/);
    assert.match(await (await admin('/admin/dealer/1')).text(), /The Smiths/);
    await admin('/admin/dealer/1/comp', { method: 'POST', body: form({ months: '2' }) });
    assert.ok(env.DB.raw.prepare('SELECT comp_until FROM dealers WHERE id = 1').get().comp_until > T + 59 * 86400);
    await admin('/admin/dealer/1/block', { method: 'POST' });
    const r = await call('/account/login', { method: 'POST', body: form({ email: 'rob@rjk.example', password: 'brand-new-password' }) });
    const t = await (await as(r.headers.get('set-cookie').split(';')[0])('/account')).text();
    assert.match(t, /suspended/);
    assert.match(await (await admin('/admin')).text(), /Paying dealers/);
  });
  globalThis.fetch = prevFetch;
}

console.log(`\n${passed} tests passed`);
