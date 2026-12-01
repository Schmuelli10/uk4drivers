// Stripe Checkout, webhook and order fulfilment (no Stripe library needed)
import { handleDealerEvent } from './dealer.js';
import { json, now, hmacHex, safeEqual, newLicenceKey, logEvent, esc, normaliseProjectCode, ensureControllersTable, normaliseKey } from './lib.js';

const STRIPE = 'https://api.stripe.com/v1';

export async function stripe(env, method, path, params) {
  const res = await fetch(STRIPE + path, {
    method,
    headers: {
      authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: params ? new URLSearchParams(params).toString() : undefined,
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`Stripe ${res.status}: ${data?.error?.message || 'error'}`);
  return data;
}

// POST /api/checkout  (form field: product)  -> redirect to Stripe's hosted payment page
export async function handleCheckout(request, env) {
  const form = await request.formData().catch(() => null);
  const code = String(form?.get('product') || '').toLowerCase();
  const product = await env.DB.prepare('SELECT * FROM products WHERE code = ? AND active = 1').bind(code).first();
  if (!product) return json({ ok: false, error: 'unknown_product' }, 400);

  const site = env.SITE_URL.replace(/\/$/, '');
  const params = {
    mode: 'payment',
    'line_items[0][price_data][currency]': 'gbp',
    'line_items[0][price_data][unit_amount]': String(product.price_pence),
    'line_items[0][price_data][product_data][name]': `${product.name} – Control4 driver (lifetime licence)`,
    'line_items[0][price_data][product_data][description]': 'One licence = one Control4 controller (one project). Lifetime, includes updates.',
    'line_items[0][quantity]': '1',
    'line_items[0][adjustable_quantity][enabled]': 'true',
    'line_items[0][adjustable_quantity][minimum]': '1',
    'line_items[0][adjustable_quantity][maximum]': '20',
    'metadata[product_code]': product.code,
    'payment_intent_data[metadata][product_code]': product.code,
    success_url: `${site}/success.html?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${site}/drivers/${product.code}.html`,
    'custom_text[submit][message]':
      'Your licence key is shown straight after payment and emailed to you. By paying you ask for immediate access to the digital download and agree that the 14-day cancellation right ends once the key is activated.',
  };
  // Project code: links the licence to the customer's controller so it activates by itself
  params['custom_fields[0][key]'] = 'project_code';
  params['custom_fields[0][label][type]'] = 'custom';
  params['custom_fields[0][label][custom]'] = 'Project code (from Licence Manager)';
  params['custom_fields[0][type]'] = 'text';
  params['custom_fields[0][optional]'] = 'true';
  params['custom_fields[0][text][maximum_length]'] = '12';
  const pc = normaliseProjectCode(form?.get('project_code'));
  if (pc) params['custom_fields[0][text][default_value]'] = pc;
  if (env.STRIPE_REQUIRE_TERMS === 'true') params['consent_collection[terms_of_service]'] = 'required';

  const session = await stripe(env, 'POST', '/checkout/sessions', params);
  return Response.redirect(session.url, 303);
}

// Issue licence keys for a paid Checkout Session. Safe to call many times (webhook + success page).
export async function fulfil(env, sessionId) {
  const existing = await env.DB.prepare('SELECT * FROM orders WHERE stripe_session_id = ?').bind(sessionId).first();
  if (existing) return loadOrder(env, sessionId);

  const s = await stripe(env, 'GET', `/checkout/sessions/${encodeURIComponent(sessionId)}?expand[]=line_items`);
  if (s.payment_status !== 'paid') return { status: 'unpaid' };

  const code = s.metadata?.product_code;
  const product = await env.DB.prepare('SELECT * FROM products WHERE code = ?').bind(code).first();
  if (!product) { await logEvent(env, 'fulfil_unknown_product', { sessionId, code }); return { status: 'error' }; }

  const qty = Math.max(1, Math.min(20, s.line_items?.data?.[0]?.quantity || 1));
  const email = s.customer_details?.email || null;
  const name = s.customer_details?.name || null;
  const t = now();

  // Claim the order first so two simultaneous calls can't both issue keys
  const claim = await env.DB.prepare(
    'INSERT OR IGNORE INTO orders (stripe_session_id, product_code, quantity, amount_pence, customer_email, customer_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
  ).bind(sessionId, code, qty, s.amount_total || 0, email, name, t).run();
  if (!claim.meta?.changes) return loadOrder(env, sessionId);

  const each = Math.round((s.amount_total || 0) / qty);
  const stmts = [];
  const keys = [];
  for (let i = 0; i < qty; i++) {
    const k = newLicenceKey();
    keys.push(k);
    stmts.push(env.DB.prepare(
      "INSERT INTO licences (licence_key, product_code, status, customer_email, customer_name, source, stripe_session_id, amount_pence, created_at) VALUES (?, ?, 'active', ?, ?, 'stripe', ?, ?, ?)",
    ).bind(k, code, email, name, sessionId, each, t));
  }
  await env.DB.batch(stmts);
  await logEvent(env, 'order', { sessionId, code, qty, email, amount: s.amount_total });

  // If a project code was given, bind the first licence to that controller straight away
  const typed = (s.custom_fields || []).find((c) => c.key === 'project_code')?.text?.value;
  const pc = normaliseProjectCode(typed);
  let project = null;
  if (typed) project = await bindToProject(env, keys[0], pc);

  const order = { status: 'ready', product: product.name, product_code: code, email, name, keys, emailed: !!(env.RESEND_API_KEY && env.EMAIL_FROM),
    project_code: pc || (typed ? String(typed).slice(0, 20) : null), project: project };
  await sendKeysEmail(env, order).catch((e) => logEvent(env, 'email_failed', String(e)));
  return order;
}

// Bind a licence to the controller with this project code. Returns { ok, name } or { ok:false, reason }
export async function bindToProject(env, key, projectCode) {
  if (!projectCode) return { ok: false, reason: 'not_found' };
  await ensureControllersTable(env);
  const ctl = await env.DB.prepare('SELECT * FROM controllers WHERE project_code = ?').bind(projectCode).first();
  if (!ctl) return { ok: false, reason: 'not_found' };
  const r = await env.DB.prepare('UPDATE licences SET controller_mac = ?, controller_host = ?, project_name = ?, activated_at = ? WHERE licence_key = ? AND controller_mac IS NULL')
    .bind(ctl.mac, ctl.controller_host, ctl.project_name, now(), key).run();
  await logEvent(env, 'bound_to_project', { key, projectCode, ok: !!r.meta?.changes });
  return { ok: !!r.meta?.changes, name: ctl.project_name || null, code: projectCode };
}

async function loadOrder(env, sessionId) {
  const o = await env.DB.prepare('SELECT o.*, p.name AS pname FROM orders o JOIN products p ON p.code = o.product_code WHERE stripe_session_id = ?').bind(sessionId).first();
  if (!o) return { status: 'pending' };
  const rows = (await env.DB.prepare('SELECT licence_key, controller_mac, project_name FROM licences WHERE stripe_session_id = ? ORDER BY id').bind(sessionId).all()).results;
  if (!rows.length) return { status: 'pending' };
  let project = null;
  if (rows[0].controller_mac) {
    await ensureControllersTable(env);
    const c = await env.DB.prepare('SELECT project_code, project_name FROM controllers WHERE mac = ?').bind(rows[0].controller_mac).first();
    if (c) project = { ok: true, name: c.project_name, code: c.project_code };
  }
  return { status: 'ready', product: o.pname, product_code: o.product_code, email: o.customer_email, name: o.customer_name, keys: rows.map((r) => r.licence_key),
    emailed: !!(env.RESEND_API_KEY && env.EMAIL_FROM), project, project_code: project?.code || null };
}

// GET /api/order?session_id=cs_...  (used by success.html)
export async function handleOrder(request, env) {
  const id = new URL(request.url).searchParams.get('session_id') || '';
  if (!/^cs_[A-Za-z0-9_]{10,200}$/.test(id)) return json({ status: 'error' }, 400);
  try { return json(await fulfil(env, id)); } catch (e) {
    await logEvent(env, 'order_lookup_failed', String(e));
    return json({ status: 'pending' });
  }
}

// POST /api/stripe/webhook
export async function handleWebhook(request, env) {
  const payload = await request.text();
  const header = request.headers.get('stripe-signature') || '';
  const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')).filter((p) => p.length === 2).map(([k, v]) => [k, v]));
  const sigs = header.split(',').filter((p) => p.startsWith('v1=')).map((p) => p.slice(3));
  const t = Number(parts.t);
  if (!t || !sigs.length || Math.abs(now() - t) > 300) return json({ ok: false }, 400);

  const expected = await hmacHex(env.STRIPE_WEBHOOK_SECRET, `${t}.${payload}`);
  if (!sigs.some((s) => safeEqual(s, expected))) return json({ ok: false }, 400);

  const event = JSON.parse(payload);
  if (await handleDealerEvent(env, event)) return json({ received: true });
  if (event.type === 'checkout.session.completed' || event.type === 'checkout.session.async_payment_succeeded') {
    await fulfil(env, event.data.object.id);
  }
  return json({ received: true });
}

// Optional: emails keys via Resend (resend.com, free tier) if RESEND_API_KEY + EMAIL_FROM are set
export async function sendKeysEmail(env, order) {
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM || !order.email) return;
  const list = order.keys.map((k) => `<li style="font-family:monospace;font-size:16px">${esc(k)}</li>`).join('');
  const body = `
    <p>Hi${order.name ? ' ' + esc(order.name.split(' ')[0]) : ''},</p>
    <p>Thanks for buying the <b>${esc(order.product)}</b> Control4 driver. Your licence key${order.keys.length > 1 ? 's are' : ' is'}:</p>
    <ul>${list}</ul>
    ${order.project?.ok ? `<p><b>Already linked to project ${esc(order.project.code)}${order.project.name ? ' (' + esc(order.project.name) + ')' : ''}.</b>
    It activates by itself within a few minutes, or straight away if you run <i>Check Licences Now</i> on the Licence Manager. Keep the key for your records.</p>` :
    `<p><b>To activate:</b> add the <i>uk4drivers Licence Manager</i> driver to the project, copy its <i>Project Code</i>, and enter it with this key at <a href="${esc(env.SITE_URL)}/activate.html">${esc(env.SITE_URL)}/activate.html</a>. Each licence works on one controller.</p>`}
    <p>Downloads and install guides: <a href="${esc(env.SITE_URL)}">${esc(env.SITE_URL)}</a></p>
    <p>uk4drivers</p>`;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      from: env.EMAIL_FROM, to: [order.email], reply_to: env.EMAIL_REPLY_TO || undefined,
      subject: `Your ${order.product} licence key${order.keys.length > 1 ? 's' : ''}`, html: body,
    }),
  });
  if (!res.ok) throw new Error('Resend ' + res.status);
}

// POST /api/activate  (form: licence_key, project_code) – redeem a key bought without a project code
export async function handleActivate(request, env) {
  const form = await request.formData().catch(() => null);
  const key = normaliseKey(form?.get('licence_key'));
  const pc = normaliseProjectCode(form?.get('project_code'));
  const ip = (request.headers.get('cf-connecting-ip') || '').slice(0, 45);
  const fails = await env.DB.prepare("SELECT COUNT(*) AS n FROM events WHERE kind = 'activate_fail' AND detail = ? AND at > ?").bind(ip, now() - 3600).first();
  if ((fails?.n || 0) >= 10) return json({ ok: false, error: 'Too many attempts. Please try again later.' }, 429);
  const fail = async (error) => {
    await env.DB.prepare('INSERT INTO events (at, kind, detail) VALUES (?, ?, ?)').bind(now(), 'activate_fail', ip).run();
    return json({ ok: false, error }, 400);
  };
  if (!key) return fail("That licence key doesn't look right. It should look like UK4-XXXXX-XXXXX-XXXXX-XXXXX.");
  if (!pc) return fail("That project code doesn't look right. It should look like XXXX-XXXX.");
  const lic = await env.DB.prepare('SELECT l.*, p.name AS pname FROM licences l JOIN products p ON p.code = l.product_code WHERE licence_key = ?').bind(key).first();
  if (!lic) return fail("We couldn't find that licence key.");
  if (lic.status !== 'active') return fail('That licence has been revoked. Please contact us.');
  if (lic.controller_mac) {
    await ensureControllersTable(env);
    const c = await env.DB.prepare('SELECT project_code FROM controllers WHERE mac = ?').bind(lic.controller_mac).first();
    if (c && c.project_code === pc) return json({ ok: true, product: lic.pname, already: true });
    return fail('That licence is already in use on another controller. Contact us if you need to move it.');
  }
  const r = await bindToProject(env, key, pc);
  if (!r.ok) return fail("We couldn't find a controller with that project code. Check the Licence Manager is installed and online, then try again.");
  return json({ ok: true, product: lic.pname, project: r.name || null });
}
