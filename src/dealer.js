// Dealer subscription: accounts, Stripe subscriptions, customer projects and licence cover.
//
// A dealer pays monthly or annually. While subscribed they can add any number of customer
// projects (by the Project Code shown in the Licence Manager). Every uk4drivers driver on a
// dealer project is licensed. Projects stay licensed for good after the subscription ends,
// for every driver released before it ended (the user's decision, 1 Dec 2026).
import { html, now, toHex, sha256Hex, safeEqual, esc, logEvent, normaliseProjectCode, ensureControllersTable } from './lib.js';
import { stripe } from './stripe.js';

const COOKIE = 'uk4_dealer';
const SESSION_DAYS = 30;
const GRACE = 3 * 86400;            // Stripe retries a failed renewal for a few days
const PBKDF2_ITER = 100000;         // the Workers maximum
const enc = new TextEncoder();

export const planPrice = (env, plan) => Number(plan === 'annual' ? env.DEALER_ANNUAL_PENCE || 25000 : env.DEALER_MONTHLY_PENCE || 2500);
const gbp = (p) => '£' + (p % 100 ? (p / 100).toFixed(2) : String(p / 100));
const ukDate = (t) => (t ? new Date(t * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/London' }) : '—');
const clip = (s, n) => String(s ?? '').trim().slice(0, n);

// ---------------------------------------------------------------------------
// Tables (created on first use, like the controllers and messages tables)
// ---------------------------------------------------------------------------
let tablesReady = false;
export async function ensureDealerTables(env) {
  if (tablesReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealers (
      id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT, company TEXT, phone TEXT,
      pass TEXT NOT NULL, created_at INTEGER NOT NULL, last_login_at INTEGER,
      stripe_customer_id TEXT, stripe_subscription_id TEXT, plan TEXT, sub_status TEXT NOT NULL DEFAULT 'none',
      paid_through INTEGER NOT NULL DEFAULT 0, cancel_at_period_end INTEGER NOT NULL DEFAULT 0,
      comp_until INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, notes TEXT)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_sessions (
      token_hash TEXT PRIMARY KEY, dealer_id INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_resets (
      token_hash TEXT PRIMARY KEY, dealer_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS dealer_projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT, dealer_id INTEGER NOT NULL, project_code TEXT NOT NULL,
      customer_name TEXT, customer_email TEXT, customer_phone TEXT, site_address TEXT, notes TEXT,
      added_at INTEGER NOT NULL, removed_at INTEGER)`),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_dealer_projects_code ON dealer_projects(project_code)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_dealer_projects_dealer ON dealer_projects(dealer_id)'),
  ]);
  tablesReady = true;
}

// Can this dealer add projects right now (paid up, or given free access by admin)?
export function dealerActive(d, t = now()) {
  if (!d || d.blocked) return false;
  return t < (d.paid_through || 0) + GRACE || t < (d.comp_until || 0);
}
const coverUntil = (d) => Math.max(d.paid_through || 0, d.comp_until || 0);

// Used by the licence check: which products does a dealer subscription license on this controller?
// Returns null when no dealer project covers it, else a function product -> boolean.
export async function dealerCover(env, mac, t = now()) {
  await ensureDealerTables(env);
  const d = await env.DB.prepare(`SELECT d.* FROM controllers c
      JOIN dealer_projects dp ON dp.project_code = c.project_code AND dp.removed_at IS NULL
      JOIN dealers d ON d.id = dp.dealer_id
    WHERE c.mac = ? AND d.blocked = 0 ORDER BY d.paid_through DESC LIMIT 1`).bind(mac).first();
  if (!d) return null;
  if (dealerActive(d, t)) return () => true;
  const until = coverUntil(d);
  return (product) => (product?.created_at || Infinity) <= until;
}

// ---------------------------------------------------------------------------
// Passwords and sessions
// ---------------------------------------------------------------------------
const fromHex = (h) => new Uint8Array(h.match(/../g).map((b) => parseInt(b, 16)));
async function pbkdf2(password, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return toHex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256));
}
export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${toHex(salt)}$${await pbkdf2(password, salt, PBKDF2_ITER)}`;
}
async function checkPassword(password, stored) {
  const [kind, iter, salt, hash] = String(stored || '').split('$');
  if (kind !== 'pbkdf2' || !salt || !hash) return false;
  return safeEqual(await pbkdf2(password, fromHex(salt), Number(iter)), hash);
}
const randomToken = () => toHex(crypto.getRandomValues(new Uint8Array(32)));

function cookieValue(request) {
  const c = (request.headers.get('cookie') || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(COOKIE + '='));
  return c ? c.slice(COOKIE.length + 1) : '';
}
async function currentDealer(request, env) {
  const tok = cookieValue(request);
  if (!/^[0-9a-f]{64}$/.test(tok)) return null;
  return env.DB.prepare(`SELECT d.* FROM dealer_sessions s JOIN dealers d ON d.id = s.dealer_id
    WHERE s.token_hash = ? AND s.expires_at > ?`).bind(await sha256Hex(tok), now()).first();
}
async function startSession(env, dealerId) {
  const tok = randomToken();
  const t = now();
  await env.DB.prepare('INSERT INTO dealer_sessions (token_hash, dealer_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256Hex(tok), dealerId, t, t + SESSION_DAYS * 86400).run();
  await env.DB.prepare('UPDATE dealers SET last_login_at = ? WHERE id = ?').bind(t, dealerId).run();
  return `${COOKIE}=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`;
}
const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;

// Simple rate limits using the events table (detail = hashed IP)
async function ipKey(request) { return (await sha256Hex('ip|' + (request.headers.get('cf-connecting-ip') || ''))).slice(0, 16); }
async function tooMany(env, kind, key, max, seconds) {
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM events WHERE kind = ? AND detail = ? AND at > ?').bind(kind, key, now() - seconds).first();
  return (r?.n || 0) >= max;
}
const note = (env, kind, key) => env.DB.prepare('INSERT INTO events (at, kind, detail) VALUES (?, ?, ?)').bind(now(), kind, key).run();

// ---------------------------------------------------------------------------
// Page layout (matches the static site)
// ---------------------------------------------------------------------------
const redirect = (to, headers = {}) => new Response(null, { status: 303, headers: { location: to, ...headers } });

function layout(title, body, { signedIn = false, status = 200, headers = {} } = {}) {
  return html(`<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} – uk4drivers</title>
<meta name="robots" content="noindex">
<meta name="theme-color" content="#edefee">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/style.css">
<style>
.acct-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:22px}
.acct .who{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;font-size:19px;color:var(--muted);margin:18px 0 0}
.acct table{width:100%;border-collapse:collapse;background:var(--paper);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:16px}
.acct th,.acct td{text-align:left;padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:top}
.acct th{font-size:14px;color:var(--muted);font-weight:600;background:#f1f3f2}
.acct tr:last-child td{border-bottom:0}
.acct .mono{font-family:ui-monospace,Consolas,monospace;font-size:15px}
.acct .pill{display:inline-block;padding:3px 10px;border-radius:20px;font-size:14px;font-weight:600;background:#e3e7e5;color:var(--ink)}
.acct .pill.on{background:#dcefe0;color:#1f5f2a}.acct .pill.off{background:#f4e1df;color:#86271f}
.acct .msg{background:var(--paper);border:1px solid var(--line);border-left:6px solid var(--neutral);border-radius:6px;padding:14px 18px;margin:0 0 24px}
.acct .msg.err{border-left-color:#a3302a}.acct .msg.ok{border-left-color:var(--earth-g)}
.acct form.stack{display:grid;gap:14px}
.acct .row2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:640px){.acct .row2{grid-template-columns:1fr}}
.acct .linkbtn{background:none;border:0;padding:0;font:inherit;color:var(--neutral);text-decoration:underline;cursor:pointer}
.acct .plan{display:flex;flex-direction:column}.acct .plan form{margin-top:auto}
.acct h2{font-size:30px;margin:0 0 16px}.acct section+section{padding-top:0}
.acct .scroll{overflow-x:auto}
</style>
</head>
<body class="acct">
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap"><a class="logo" href="/" aria-label="uk4drivers home">uk<b>4</b>drivers</a><nav aria-label="Main"><a href="/#drivers">Drivers</a><a href="/dealers.html">Dealers</a><a href="/how-it-works.html">How it works</a><a href="/contact.html">Contact</a><a href="/account" aria-current=page>${signedIn ? 'Account' : 'Sign in'}</a></nav></div></header>
<main id="main">
${body}
</main>
<footer><div class="wrap">
<div class="f-brand"><a class="logo" href="/">uk<b>4</b>drivers</a><p>Control4 drivers for the systems in UK homes.</p></div>
<nav class="f-links" aria-label="Footer"><a href="/#drivers">Drivers</a><a href="/dealers.html">Dealers</a><a href="/how-it-works.html">How it works</a><a href="/contact.html">Contact</a><a href="/terms.html">Terms</a><a href="/privacy.html">Privacy</a></nav>
<p class="f-small">Prices are final: we're not VAT registered, so no VAT is added. Control4 is a trademark of Snap One, LLC. Other product names are trademarks of their respective owners. uk4drivers is independent and isn't affiliated with or endorsed by any of them.</p>
</div></footer>
</body>
</html>`, status, headers);
}

const box = (kind, text) => (text ? `<div class="msg ${kind}" role="status">${text}</div>` : '');

function authPage(title, lead, formHtml, aside = '') {
  return `<section class="hero page-hero"><div class="wrap"><h1>${esc(title)}</h1>${lead ? `<p class="lead">${lead}</p>` : ''}</div></section>
<section class="tight"><div class="wrap split"><div>${formHtml}</div><aside>${aside}</aside></div></section>`;
}
const planAside = (env) => `<div class="card"><h3>Dealer subscription</h3><ul class="check">
<li>Every uk4drivers driver, for every customer</li><li>Add as many projects as you like</li>
<li>${gbp(planPrice(env, 'monthly'))} a month or ${gbp(planPrice(env, 'annual'))} a year</li>
<li>Projects you add stay licensed if you cancel</li></ul><p><a href="/dealers.html">How the dealer subscription works</a></p></div>`;

function signupForm(env, v = {}, err = '') {
  return authPage('Create a dealer account', 'One account for your company. Subscribe once you\'re in, then add your customers\' projects.',
    `${box('err', err)}<form class="card stack" method="post" action="/account/signup">
  <div class="row2"><label>Your name<input name="name" required maxlength="100" autocomplete="name" value="${esc(v.name)}"></label>
  <label>Company<input name="company" required maxlength="120" autocomplete="organization" value="${esc(v.company)}"></label></div>
  <div class="row2"><label>Email<input name="email" type="email" required maxlength="200" autocomplete="email" value="${esc(v.email)}"></label>
  <label><span>Phone <span class="muted" style="font-weight:400">(optional)</span></span><input name="phone" maxlength="40" autocomplete="tel" value="${esc(v.phone)}"></label></div>
  <label><span>Password <span class="muted" style="font-weight:400">(at least 10 characters)</span></span><input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
  <label style="display:flex;gap:10px;align-items:flex-start;font-weight:400"><input type="checkbox" name="terms" value="1" required style="width:auto;margin-top:4px"> <span>I agree to the <a href="/terms.html">terms</a>, including the dealer subscription terms, and the <a href="/privacy.html">privacy notice</a>.</span></label>
  <label class="hp" aria-hidden="true">Leave this empty<input name="website" tabindex="-1" autocomplete="off"></label>
  <div><button class="btn">Create account</button></div>
  <p class="note" style="margin:0">Already have an account? <a href="/account/login">Sign in</a></p>
</form>`, planAside(env));
}

function loginForm(env, email = '', err = '', ok = '') {
  return authPage('Dealer sign in', '', `${box('err', err)}${box('ok', ok)}<form class="card stack" method="post" action="/account/login">
  <label>Email<input name="email" type="email" required maxlength="200" autocomplete="email" value="${esc(email)}" autofocus></label>
  <label>Password<input name="password" type="password" required maxlength="200" autocomplete="current-password"></label>
  <div><button class="btn">Sign in</button></div>
  <p class="note" style="margin:0"><a href="/account/forgot">Forgotten your password?</a> · New here? <a href="/account/signup">Create a dealer account</a></p>
</form>`, planAside(env));
}

// ---------------------------------------------------------------------------
// Router for /account/*
// ---------------------------------------------------------------------------
export async function handleAccount(request, env) {
  await ensureDealerTables(env);
  await ensureControllersTable(env);
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, '') || '/account';
  const method = request.method;
  if (method === 'POST') {
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) return html('Forbidden', 403);
  }
  const form = method === 'POST' ? await request.formData().catch(() => null) : null;
  const f = (k, n = 200) => clip(form?.get(k), n);
  const DB = env.DB;

  // ----- sign up -----
  if (path === '/account/signup') {
    if (method === 'GET') return layout('Create a dealer account', signupForm(env));
    const v = { name: f('name', 100), company: f('company', 120), email: f('email').toLowerCase(), phone: f('phone', 40) };
    if (f('website')) return redirect('/account/login');
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_signup', ip, 5, 3600)) return layout('Create a dealer account', signupForm(env, v, 'Too many sign-ups from here. Please try again later.'), { status: 429 });
    const pw = String(form?.get('password') || '');
    let err = '';
    if (!v.name || !v.company) err = 'Please enter your name and company.';
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.email)) err = "That email address doesn't look right.";
    else if (pw.length < 10) err = 'Please choose a password of at least 10 characters.';
    else if (!form?.get('terms')) err = 'Please agree to the terms to continue.';
    if (err) return layout('Create a dealer account', signupForm(env, v, err), { status: 400 });
    await note(env, 'dealer_signup', ip);
    const exists = await DB.prepare('SELECT id FROM dealers WHERE email = ?').bind(v.email).first();
    if (exists) return layout('Create a dealer account', signupForm(env, v, 'There\'s already an account with that email. <a href="/account/login">Sign in</a> or <a href="/account/forgot">reset your password</a>.'), { status: 400 });
    const r = await DB.prepare('INSERT INTO dealers (email, name, company, phone, pass, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(v.email, v.name, v.company, v.phone || null, await hashPassword(pw), now()).run();
    const id = r.meta?.last_row_id || (await DB.prepare('SELECT id FROM dealers WHERE email = ?').bind(v.email).first()).id;
    await logEvent(env, 'dealer_signup_ok', { id, email: v.email, company: v.company });
    return redirect('/account?new=1', { 'set-cookie': await startSession(env, id) });
  }

  // ----- sign in / out -----
  if (path === '/account/login') {
    if (method === 'GET') return layout('Dealer sign in', loginForm(env, '', '', url.searchParams.get('reset') ? 'Your password has been changed. Please sign in.' : ''));
    const email = f('email').toLowerCase();
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_login_fail', ip, 10, 900)) return layout('Dealer sign in', loginForm(env, email, 'Too many attempts. Please wait 15 minutes and try again.'), { status: 429 });
    const d = await DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(email).first();
    const ok = d ? await checkPassword(String(form?.get('password') || ''), d.pass) : (await hashPassword('x'), false);
    if (!ok) {
      await note(env, 'dealer_login_fail', ip);
      return layout('Dealer sign in', loginForm(env, email, "That email and password don't match."), { status: 400 });
    }
    return redirect('/account', { 'set-cookie': await startSession(env, d.id) });
  }
  if (path === '/account/logout') {
    const tok = cookieValue(request);
    if (/^[0-9a-f]{64}$/.test(tok)) await DB.prepare('DELETE FROM dealer_sessions WHERE token_hash = ?').bind(await sha256Hex(tok)).run();
    return redirect('/account/login', { 'set-cookie': clearCookie });
  }

  // ----- forgotten password -----
  if (path === '/account/forgot') {
    const page = (msg = '', kind = 'ok') => layout('Reset your password', authPage('Reset your password', 'Enter your account email and we\'ll send you a link to choose a new password.',
      `${box(kind, msg)}<form class="card stack" method="post" action="/account/forgot"><label>Email<input name="email" type="email" required maxlength="200" autocomplete="email"></label><div><button class="btn">Send reset link</button></div>
      <p class="note" style="margin:0"><a href="/account/login">Back to sign in</a></p></form>`));
    if (method === 'GET') return page();
    const ip = await ipKey(request);
    if (await tooMany(env, 'dealer_forgot', ip, 5, 3600)) return page('Too many requests. Please try again later.', 'err');
    await note(env, 'dealer_forgot', ip);
    const d = await DB.prepare('SELECT * FROM dealers WHERE email = ?').bind(f('email').toLowerCase()).first();
    if (d) {
      const tok = randomToken();
      await DB.prepare('INSERT INTO dealer_resets (token_hash, dealer_id, expires_at) VALUES (?, ?, ?)').bind(await sha256Hex(tok), d.id, now() + 3600).run();
      const link = `${env.SITE_URL.replace(/\/$/, '')}/account/reset?token=${tok}`;
      await sendEmail(env, d.email, 'Reset your uk4drivers password',
        `<p>Hi ${esc((d.name || '').split(' ')[0])},</p><p>Use this link to choose a new password for your uk4drivers dealer account. It works once, for the next hour:</p>
        <p><a href="${esc(link)}">${esc(link)}</a></p><p>If you didn't ask for this, you can ignore this email.</p><p>uk4drivers</p>`).catch((e) => logEvent(env, 'email_failed', String(e)));
    }
    return page('If there\'s an account with that email, we\'ve sent it a reset link. It works for one hour.');
  }
  if (path === '/account/reset') {
    const tok = method === 'POST' ? f('token', 80) : String(url.searchParams.get('token') || '');
    const row = /^[0-9a-f]{64}$/.test(tok) ? await DB.prepare('SELECT * FROM dealer_resets WHERE token_hash = ? AND used = 0 AND expires_at > ?').bind(await sha256Hex(tok), now()).first() : null;
    const page = (err = '') => layout('Choose a new password', authPage('Choose a new password', '', row ? `${box('err', err)}<form class="card stack" method="post" action="/account/reset">
      <input type="hidden" name="token" value="${esc(tok)}"><label><span>New password <span class="muted" style="font-weight:400">(at least 10 characters)</span></span><input name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"></label>
      <div><button class="btn">Save password</button></div></form>` : `${box('err', 'That reset link has expired or has already been used.')}<p><a class="btn ghost" href="/account/forgot">Send a new link</a></p>`));
    if (method === 'GET' || !row) return page();
    const pw = String(form?.get('password') || '');
    if (pw.length < 10) return page('Please choose a password of at least 10 characters.');
    await DB.batch([
      DB.prepare('UPDATE dealers SET pass = ? WHERE id = ?').bind(await hashPassword(pw), row.dealer_id),
      DB.prepare('UPDATE dealer_resets SET used = 1 WHERE dealer_id = ?').bind(row.dealer_id),
      DB.prepare('DELETE FROM dealer_sessions WHERE dealer_id = ?').bind(row.dealer_id),
    ]);
    await logEvent(env, 'dealer_password_reset', { id: row.dealer_id });
    return redirect('/account/login?reset=1');
  }

  // ----- everything below needs a signed-in dealer -----
  const d = await currentDealer(request, env);
  if (!d) return redirect('/account/login');
  if (d.blocked) return layout('Account suspended', authPage('Account suspended', 'This dealer account has been suspended. Please <a href="/contact.html">contact us</a>.', ''), { signedIn: true });
  const active = dealerActive(d);

  // ----- subscribe -----
  if (path === '/account/subscribe' && method === 'POST') {
    const plan = f('plan') === 'annual' ? 'annual' : 'monthly';
    if (['active', 'trialing', 'past_due'].includes(d.sub_status)) return redirect('/account');
    let customer = d.stripe_customer_id;
    if (!customer) {
      const c = await stripe(env, 'POST', '/customers', { email: d.email, name: d.company || d.name || '', 'metadata[dealer_id]': String(d.id) });
      customer = c.id;
      await DB.prepare('UPDATE dealers SET stripe_customer_id = ? WHERE id = ?').bind(customer, d.id).run();
    }
    const site = env.SITE_URL.replace(/\/$/, '');
    const params = {
      mode: 'subscription', customer, client_reference_id: String(d.id),
      'line_items[0][price_data][currency]': 'gbp',
      'line_items[0][price_data][unit_amount]': String(planPrice(env, plan)),
      'line_items[0][price_data][recurring][interval]': plan === 'annual' ? 'year' : 'month',
      'line_items[0][price_data][product_data][name]': `uk4drivers dealer subscription (${plan === 'annual' ? 'annual' : 'monthly'})`,
      'line_items[0][quantity]': '1',
      'metadata[dealer_id]': String(d.id), 'metadata[kind]': 'dealer',
      'subscription_data[metadata][dealer_id]': String(d.id),
      success_url: `${site}/account/subscribed?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${site}/account`,
      'custom_text[submit][message]': 'Renews automatically until you cancel. Cancel any time from your uk4drivers account. Projects you add stay licensed after you cancel.',
    };
    if (env.STRIPE_REQUIRE_TERMS === 'true') params['consent_collection[terms_of_service]'] = 'required';
    const s = await stripe(env, 'POST', '/checkout/sessions', params);
    await logEvent(env, 'dealer_checkout', { id: d.id, plan });
    return Response.redirect(s.url, 303);
  }
  if (path === '/account/subscribed') {
    const sid = String(url.searchParams.get('session_id') || '');
    if (/^cs_[A-Za-z0-9_]{10,200}$/.test(sid)) {
      try {
        const s = await stripe(env, 'GET', `/checkout/sessions/${encodeURIComponent(sid)}`);
        if (String(s.client_reference_id) === String(d.id) && s.subscription) await syncSubscription(env, typeof s.subscription === 'string' ? s.subscription : s.subscription.id, s.customer);
      } catch (e) { await logEvent(env, 'dealer_sync_failed', String(e)); }
    }
    return redirect('/account?welcome=1');
  }
  if (path === '/account/billing' && method === 'POST') {
    if (!d.stripe_customer_id) return redirect('/account');
    try {
      const p = await stripe(env, 'POST', '/billing_portal/sessions', { customer: d.stripe_customer_id, return_url: `${env.SITE_URL.replace(/\/$/, '')}/account` });
      return Response.redirect(p.url, 303);
    } catch (e) {
      await logEvent(env, 'dealer_portal_failed', String(e));
      return redirect('/account?billing_error=1');
    }
  }

  // ----- projects -----
  if (path === '/account/projects' && method === 'POST') {
    const back = (err, v = {}) => dashboard(env, d, { err, v, status: 400 });
    if (!active) return back('Your subscription isn\'t active, so you can\'t add projects at the moment.');
    const pc = normaliseProjectCode(f('project_code'));
    const v = { project_code: f('project_code', 20), customer_name: f('customer_name', 120), customer_email: f('customer_email', 200), customer_phone: f('customer_phone', 40), site_address: f('site_address', 300), notes: f('notes', 1000) };
    if (!pc) return back("That project code doesn't look right. It's 8 characters, like K7MQ-4XPD, shown in the Licence Manager's Project Code property.", v);
    if (!v.customer_name) return back('Please enter the customer\'s name, so you can find the project again.', v);
    const ctl = await DB.prepare('SELECT * FROM controllers WHERE project_code = ?').bind(pc).first();
    if (!ctl) return back(`We haven't seen a controller with project code ${esc(pc)} yet. Check the uk4drivers Licence Manager is installed in that project and the controller is online, then try again.`, v);
    const taken = await DB.prepare('SELECT dealer_id FROM dealer_projects WHERE project_code = ? AND removed_at IS NULL').bind(pc).first();
    if (taken) return back(taken.dealer_id === d.id ? 'That project is already on your account.' : 'That project is linked to another dealer account. Please <a href="/contact.html">contact us</a> if it should be yours.', v);
    await DB.prepare(`INSERT INTO dealer_projects (dealer_id, project_code, customer_name, customer_email, customer_phone, site_address, notes, added_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).bind(d.id, pc, v.customer_name, v.customer_email || null, v.customer_phone || null, v.site_address || null, v.notes || null, now()).run();
    await logEvent(env, 'dealer_project_added', { dealer: d.id, project: pc });
    return redirect('/account?added=' + encodeURIComponent(pc) + '#projects');
  }
  const pm = path.match(/^\/account\/projects\/(\d+)(?:\/(remove))?$/);
  if (pm) {
    const p = await DB.prepare(`SELECT dp.*, c.project_name, c.controller_host, c.last_seen, c.mac FROM dealer_projects dp
      LEFT JOIN controllers c ON c.project_code = dp.project_code WHERE dp.id = ? AND dp.dealer_id = ? AND dp.removed_at IS NULL`).bind(Number(pm[1]), d.id).first();
    if (!p) return redirect('/account#projects');
    if (method === 'POST' && pm[2] === 'remove') {
      await DB.prepare('UPDATE dealer_projects SET removed_at = ? WHERE id = ?').bind(now(), p.id).run();
      await logEvent(env, 'dealer_project_removed', { dealer: d.id, project: p.project_code });
      return redirect('/account?removed=1#projects');
    }
    if (method === 'POST') {
      const name = f('customer_name', 120);
      if (name) {
        await DB.prepare('UPDATE dealer_projects SET customer_name=?, customer_email=?, customer_phone=?, site_address=?, notes=? WHERE id=?')
          .bind(name, f('customer_email') || null, f('customer_phone', 40) || null, f('site_address', 300) || null, f('notes', 1000) || null, p.id).run();
      }
      return redirect('/account?saved=1#projects');
    }
    const drivers = await driversOn(env, p.mac);
    return layout(p.customer_name || p.project_code, `<section class="hero page-hero"><div class="wrap"><p class="crumb"><a href="/account#projects">Your account</a></p>
      <h1>${esc(p.customer_name || p.project_code)}</h1><p class="lead">Project code <span class="mono">${esc(p.project_code)}</span>${p.project_name ? ` · ${esc(p.project_name)}` : ''}</p></div></section>
      <section class="tight"><div class="wrap split"><form class="card stack" method="post">
        <h2 style="font-size:26px;margin:0">Customer details</h2>
        <label>Customer name<input name="customer_name" required maxlength="120" value="${esc(p.customer_name)}"></label>
        <div class="row2"><label>Email<input name="customer_email" type="email" maxlength="200" value="${esc(p.customer_email)}"></label>
        <label>Phone<input name="customer_phone" maxlength="40" value="${esc(p.customer_phone)}"></label></div>
        <label>Site address<textarea name="site_address" rows="3" maxlength="300">${esc(p.site_address)}</textarea></label>
        <label>Notes<textarea name="notes" rows="3" maxlength="1000">${esc(p.notes)}</textarea></label>
        <div><button class="btn">Save</button></div></form>
      <aside><div class="card"><h3>Controller</h3><p>${esc(p.project_name || p.controller_host || 'Not named')}<br>Last checked in: ${ukDate(p.last_seen)}<br>Added to your account: ${ukDate(p.added_at)}</p>
        <h3>Drivers on this controller</h3><p>${drivers.length ? drivers.map(esc).join(', ') : 'None seen yet'}</p></div>
        <div class="card"><h3>Remove project</h3><p>Removing it stops your subscription licensing the drivers on this controller.</p>
        <form method="post" action="/account/projects/${p.id}/remove" onsubmit="return confirm('Remove this project from your account? The uk4drivers drivers on that controller will no longer be licensed by your subscription.')"><button class="btn ghost">Remove project</button></form></div></aside>
      </div></section>`, { signedIn: true });
  }

  // ----- account details -----
  if (path === '/account/details') {
    let msg = '', kind = 'ok';
    if (method === 'POST') {
      if (f('action') === 'password') {
        if (!(await checkPassword(String(form?.get('current') || ''), d.pass))) { msg = 'Your current password is wrong.'; kind = 'err'; }
        else if (String(form?.get('password') || '').length < 10) { msg = 'Please choose a new password of at least 10 characters.'; kind = 'err'; }
        else {
          await DB.prepare('UPDATE dealers SET pass = ? WHERE id = ?').bind(await hashPassword(String(form.get('password'))), d.id).run();
          msg = 'Password changed.';
        }
      } else {
        if (!f('name', 100) || !f('company', 120)) { msg = 'Please enter your name and company.'; kind = 'err'; }
        else {
          await DB.prepare('UPDATE dealers SET name = ?, company = ?, phone = ? WHERE id = ?').bind(f('name', 100), f('company', 120), f('phone', 40) || null, d.id).run();
          Object.assign(d, { name: f('name', 100), company: f('company', 120), phone: f('phone', 40) });
          msg = 'Details saved.';
        }
      }
    }
    return layout('Account details', `<section class="hero page-hero"><div class="wrap"><p class="crumb"><a href="/account">Your account</a></p><h1>Account details</h1></div></section>
      <section class="tight"><div class="wrap">${box(kind, esc(msg))}<div class="acct-grid">
      <form class="card stack" method="post"><input type="hidden" name="action" value="details"><h3>Your details</h3>
        <label>Name<input name="name" required maxlength="100" value="${esc(d.name)}"></label>
        <label>Company<input name="company" required maxlength="120" value="${esc(d.company)}"></label>
        <label>Phone<input name="phone" maxlength="40" value="${esc(d.phone)}"></label>
        <p class="note" style="margin:0">Sign-in email: ${esc(d.email)}. To change it, <a href="/contact.html">contact us</a>.</p>
        <div><button class="btn">Save details</button></div></form>
      <form class="card stack" method="post"><input type="hidden" name="action" value="password"><h3>Change password</h3>
        <label>Current password<input name="current" type="password" required autocomplete="current-password"></label>
        <label>New password<input name="password" type="password" required minlength="10" autocomplete="new-password"></label>
        <div><button class="btn">Change password</button></div></form>
      </div></div></section>`, { signedIn: true });
  }

  if (path === '/account') return dashboard(env, d, { q: url.searchParams });
  return redirect('/account');
}

async function driversOn(env, mac) {
  if (!mac) return [];
  const rows = (await env.DB.prepare(`SELECT DISTINCT p.name FROM products p WHERE p.code IN (
      SELECT product_code FROM trials WHERE controller_mac = ?1 UNION SELECT product_code FROM licences WHERE controller_mac = ?1) ORDER BY p.name`).bind(mac).all()).results;
  return rows.map((r) => r.name);
}

async function dashboard(env, d, { err = '', v = {}, status = 200, q = new URLSearchParams() }) {
  const DB = env.DB;
  const t = now();
  const active = dealerActive(d, t);
  const projects = (await DB.prepare(`SELECT dp.*, c.project_name, c.controller_host, c.last_seen, c.mac FROM dealer_projects dp
    LEFT JOIN controllers c ON c.project_code = dp.project_code WHERE dp.dealer_id = ? AND dp.removed_at IS NULL ORDER BY dp.customer_name COLLATE NOCASE`).bind(d.id).all()).results;
  for (const p of projects) p.drivers = await driversOn(env, p.mac);
  const bought = (await DB.prepare(`SELECT l.licence_key, l.created_at, p.name AS pname, c.project_code FROM licences l JOIN products p ON p.code = l.product_code
    LEFT JOIN controllers c ON c.mac = l.controller_mac WHERE lower(l.customer_email) = ? AND l.status = 'active' ORDER BY l.id DESC LIMIT 200`).bind(d.email).all()).results;
  const subscribed = ['active', 'trialing', 'past_due'].includes(d.sub_status);

  let sub;
  if (subscribed || (active && d.sub_status !== 'none')) {
    const planName = d.plan === 'annual' ? `Annual · ${gbp(planPrice(env, 'annual'))} a year` : `Monthly · ${gbp(planPrice(env, 'monthly'))} a month`;
    const state = d.sub_status === 'past_due' ? '<span class="pill off">Payment overdue</span>'
      : d.cancel_at_period_end ? `<span class="pill">Cancels on ${ukDate(d.paid_through)}</span>` : '<span class="pill on">Active</span>';
    sub = `<div class="card"><h3>Dealer subscription</h3><p>${planName}</p><p>${state}</p>
      <p>${d.cancel_at_period_end ? `You can add projects until ${ukDate(d.paid_through)}.` : d.sub_status === 'past_due' ? 'Your last payment failed. Please update your card to keep adding projects.' : `Next payment: ${ukDate(d.paid_through)}`}</p>
      <form method="post" action="/account/billing"><button class="btn ghost">Manage billing</button></form>
      <p class="note">Change card, download invoices or cancel.</p></div>`;
  } else if (active) {
    sub = `<div class="card"><h3>Dealer access</h3><p><span class="pill on">Active</span></p><p>Free dealer access until ${ukDate(d.comp_until)}.</p></div>`;
  } else {
    const ended = coverUntil(d);
    sub = `<div class="card"><h3>Dealer subscription</h3>${ended ? `<p><span class="pill off">Ended ${ukDate(ended)}</span></p><p>Projects you added stay licensed for drivers released before then. Subscribe again to add new projects and get newer drivers.</p>`
      : '<p><span class="pill">Not subscribed</span></p><p>Subscribe to license every uk4drivers driver on all your customers\' projects.</p>'}</div>
      ${['monthly', 'annual'].map((plan) => `<div class="card plan"><h3>${plan === 'annual' ? 'Annual' : 'Monthly'}</h3>
        <p class="price">${gbp(planPrice(env, plan))} <span>${plan === 'annual' ? 'a year' : 'a month'}</span></p>
        <p>${plan === 'annual' ? `Pay yearly and save ${gbp(planPrice(env, 'monthly') * 12 - planPrice(env, 'annual'))} compared with monthly.` : 'Cancel any time.'}</p>
        <form method="post" action="/account/subscribe"><input type="hidden" name="plan" value="${plan}"><button class="btn">Subscribe ${plan === 'annual' ? 'yearly' : 'monthly'}</button></form></div>`).join('')}`;
  }

  const notice = q.get('new') ? box('ok', 'Welcome! Your account is ready. Choose a plan below to start adding projects.')
    : q.get('welcome') ? box('ok', 'Thanks for subscribing. You can now add your customers\' projects.')
    : q.get('added') ? box('ok', `Project ${esc(q.get('added'))} added. Its drivers will be licensed within a few minutes, or straight away with <b>Check Licences Now</b> on the Licence Manager.`)
    : q.get('removed') ? box('ok', 'Project removed.') : q.get('saved') ? box('ok', 'Customer details saved.')
    : q.get('billing_error') ? box('err', 'Billing management isn\'t available right now. Please <a href="/contact.html">contact us</a> and we\'ll help.') : '';
  return layout('Your account', `<section class="hero page-hero"><div class="wrap">
    <h1>${esc(d.company || 'Your account')}</h1>
    <div class="who"><span>Signed in as ${esc(d.email)}</span><a href="/account/details">Account details</a><form method="post" action="/account/logout"><button class="linkbtn">Sign out</button></form></div></div></section>
  <section class="tight"><div class="wrap">
    ${notice}<div class="acct-grid">${sub}</div>
  </div></section>
  <section class="tight" id="projects"><div class="wrap">
    <h2>Customer projects</h2>
    ${box('err', err)}
    ${active ? `<details class="card" ${err || !projects.length ? 'open' : ''} style="margin-bottom:24px"><summary style="cursor:pointer;font-weight:600;font-size:18px">Add a project</summary>
      <form class="stack" method="post" action="/account/projects" style="margin-top:16px">
        <p class="note" style="margin:0">Install the free <a href="/downloads/uk4drivers_licence.c4z">Licence Manager</a> in the customer's project, then copy its Project Code here. Every uk4drivers driver on that controller is licensed within a few minutes, or straight away with <b>Check Licences Now</b>.</p>
        <div class="row2"><label>Project code<input name="project_code" required maxlength="12" placeholder="XXXX-XXXX" autocomplete="off" value="${esc(v.project_code)}"></label>
        <label>Customer name<input name="customer_name" required maxlength="120" value="${esc(v.customer_name)}"></label></div>
        <div class="row2"><label><span>Customer email <span class="muted" style="font-weight:400">(optional)</span></span><input name="customer_email" type="email" maxlength="200" value="${esc(v.customer_email)}"></label>
        <label><span>Customer phone <span class="muted" style="font-weight:400">(optional)</span></span><input name="customer_phone" maxlength="40" value="${esc(v.customer_phone)}"></label></div>
        <label><span>Site address <span class="muted" style="font-weight:400">(optional)</span></span><input name="site_address" maxlength="300" value="${esc(v.site_address)}"></label>
        <label><span>Notes <span class="muted" style="font-weight:400">(optional)</span></span><input name="notes" maxlength="1000" value="${esc(v.notes)}"></label>
        <div><button class="btn">Add project</button></div></form></details>` : `<p class="note">Subscribe to add projects.</p>`}
    ${projects.length ? `<div class="scroll"><table><tr><th>Customer</th><th>Project code</th><th>Controller</th><th>Drivers</th><th>Added</th></tr>
      ${projects.map((p) => `<tr><td><a href="/account/projects/${p.id}">${esc(p.customer_name || '(no name)')}</a>${p.site_address ? `<br><span class="muted">${esc(p.site_address)}</span>` : ''}</td>
        <td class="mono">${esc(p.project_code)}</td><td>${esc(p.project_name || p.controller_host || '—')}<br><span class="muted">Seen ${ukDate(p.last_seen)}</span></td>
        <td>${p.drivers.length ? p.drivers.map(esc).join(', ') : '<span class="muted">None yet</span>'}</td><td class="muted">${ukDate(p.added_at)}</td></tr>`).join('')}</table></div>`
      : '<p class="muted">No projects yet.</p>'}
  </div></section>
  ${bought.length ? `<section class="tight"><div class="wrap"><h2>Licences you've bought</h2><div class="scroll"><table><tr><th>Driver</th><th>Licence key</th><th>Project</th><th>Bought</th></tr>
    ${bought.map((b) => `<tr><td>${esc(b.pname)}</td><td class="mono">${esc(b.licence_key)}</td><td class="mono">${esc(b.project_code || 'Not activated')}</td><td class="muted">${ukDate(b.created_at)}</td></tr>`).join('')}</table></div></div></section>` : ''}
  `, { signedIn: true, status });
}

// ---------------------------------------------------------------------------
// Stripe subscription sync (webhook + return from Checkout)
// ---------------------------------------------------------------------------
export async function syncSubscription(env, subId, customerId) {
  await ensureDealerTables(env);
  const sub = await stripe(env, 'GET', `/subscriptions/${encodeURIComponent(subId)}`);
  let d = null;
  const metaId = Number(sub.metadata?.dealer_id);
  if (metaId) d = await env.DB.prepare('SELECT * FROM dealers WHERE id = ?').bind(metaId).first();
  const cust = typeof sub.customer === 'string' ? sub.customer : sub.customer?.id || customerId;
  if (!d && cust) d = await env.DB.prepare('SELECT * FROM dealers WHERE stripe_customer_id = ?').bind(cust).first();
  if (!d) { await logEvent(env, 'dealer_sub_unknown', { subId, cust }); return null; }

  const item = sub.items?.data?.[0];
  const periodEnd = Number(sub.current_period_end ?? item?.current_period_end ?? 0);
  const plan = item?.price?.recurring?.interval === 'year' ? 'annual' : 'monthly';
  let paid = d.paid_through || 0;
  if ((sub.status === 'active' || sub.status === 'trialing') && periodEnd) paid = Math.max(paid, periodEnd);
  if (sub.status === 'canceled' && sub.ended_at) paid = Math.min(paid, Number(sub.ended_at));
  const wasActive = dealerActive(d);
  await env.DB.prepare(`UPDATE dealers SET stripe_subscription_id = ?, stripe_customer_id = COALESCE(stripe_customer_id, ?), sub_status = ?, plan = ?,
      paid_through = ?, cancel_at_period_end = ? WHERE id = ?`)
    .bind(sub.id, cust || null, sub.status, plan, paid, sub.cancel_at_period_end || sub.cancel_at ? 1 : 0, d.id).run();
  await logEvent(env, 'dealer_sub', { dealer: d.id, status: sub.status, plan, paid_through: paid });
  const now_ = { ...d, paid_through: paid };
  if (!wasActive && dealerActive(now_) && env.CONTACT_TO) {
    await sendEmail(env, env.CONTACT_TO, `New dealer subscription: ${d.company || d.email}`,
      `<p><b>${esc(d.company || '')}</b> (${esc(d.name || '')}, ${esc(d.email)}) has subscribed (${plan}).</p>`).catch(() => {});
  }
  return sub.status;
}

// Webhook events for dealer subscriptions. Returns true if it handled the event.
export async function handleDealerEvent(env, event) {
  const o = event.data?.object || {};
  if (event.type.startsWith('checkout.session.') && o.mode === 'subscription') {
    if (o.subscription) await syncSubscription(env, typeof o.subscription === 'string' ? o.subscription : o.subscription.id, o.customer);
    return true;
  }
  if (event.type.startsWith('customer.subscription.')) { await syncSubscription(env, o.id, o.customer); return true; }
  if (event.type === 'invoice.paid' || event.type === 'invoice.payment_succeeded' || event.type === 'invoice.payment_failed') {
    const subId = o.subscription || o.parent?.subscription_details?.subscription;
    if (subId) await syncSubscription(env, typeof subId === 'string' ? subId : subId.id, o.customer);
    return true;
  }
  return false;
}

async function sendEmail(env, to, subject, body) {
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) return;
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: env.EMAIL_FROM, to: [to], reply_to: env.EMAIL_REPLY_TO || undefined, subject, html: body }),
  });
  if (!res.ok) throw new Error('Resend ' + res.status);
}
