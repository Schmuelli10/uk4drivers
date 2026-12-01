// Admin portal: /admin  (password protected)
import { html, now, hmacHex, sha256Hex, safeEqual, esc, fmtDate, fmtGBP, newLicenceKey, logEvent } from './lib.js';
import { sendKeysEmail, bindToProject } from './stripe.js';
import { normaliseProjectCode, ensureControllersTable } from './lib.js';
import { ensureMessagesTable } from './contact.js';
import { ensureDealerTables, dealerActive, planPrice } from './dealer.js';

const COOKIE = 'uk4_admin';
const SESSION_HOURS = 12;

async function makeSession(env) {
  const exp = now() + SESSION_HOURS * 3600;
  return `${exp}.${await hmacHex(env.ADMIN_SESSION_SECRET, 'admin|' + exp)}`;
}
async function isAuthed(request, env) {
  const c = (request.headers.get('cookie') || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(COOKIE + '='));
  if (!c) return false;
  const [exp, sig] = c.slice(COOKIE.length + 1).split('.');
  if (!exp || !sig || Number(exp) < now()) return false;
  return safeEqual(sig, await hmacHex(env.ADMIN_SESSION_SECRET, 'admin|' + exp));
}
const redirect = (to, headers = {}) => new Response(null, { status: 303, headers: { location: to, ...headers } });

function page(title, body, nav = true) {
  return html(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>${esc(title)} · uk4drivers admin</title>
<style>
:root{--bg:#0f1720;--panel:#17212c;--line:#263445;--text:#e6edf3;--muted:#8b9bab;--accent:#3fb6a8;--bad:#e5534b;--warn:#d9a23b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
header{display:flex;gap:18px;align-items:center;padding:12px 22px;border-bottom:1px solid var(--line);background:var(--panel)}
header b{color:var(--accent);margin-right:12px}header a{color:var(--muted);text-decoration:none}header a:hover{color:var(--text)}
main{padding:22px;max-width:1300px}h1{font-size:20px;margin:0 0 16px}h2{font-size:15px;margin:24px 0 10px;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line)}th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}tr:hover td{background:#1b2735}
a{color:var(--accent)}code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.card{background:var(--panel);border:1px solid var(--line);padding:14px;border-radius:6px}
.card .n{font-size:24px;font-weight:700}.card .l{color:var(--muted);font-size:12px}
input,select,textarea{background:#0c131a;color:var(--text);border:1px solid var(--line);border-radius:4px;padding:7px 9px;font:inherit}
button{background:var(--accent);color:#06201d;border:0;border-radius:4px;padding:7px 14px;font-weight:600;cursor:pointer}
button.bad{background:var(--bad);color:#fff}button.ghost{background:transparent;color:var(--text);border:1px solid var(--line)}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:0 6px 6px 0}.tag{padding:1px 7px;border-radius:10px;font-size:12px;background:#263445}
.tag.active,.tag.licensed{background:#1d4a44;color:#7ee2d5}.tag.revoked,.tag.expired{background:#4a1f1d;color:#f3a29d}.tag.trial{background:#4a3a1d;color:#f0cf8a}
.muted{color:var(--muted)}.grid2{display:grid;grid-template-columns:180px 1fr;gap:6px 14px}.box{background:var(--panel);border:1px solid var(--line);padding:16px;border-radius:6px;margin-bottom:14px}
</style></head><body>${nav ? `<header><b>uk4drivers admin</b><a href="/admin">Dashboard</a><a href="/admin/licences">Licences</a><a href="/admin/customers">Customers</a><a href="/admin/dealers">Dealers</a><a href="/admin/messages">Messages</a><a href="/admin/trials">Trials</a><a href="/admin/controllers">Controllers</a><a href="/admin/issue">Issue licence</a><a href="/admin/products">Drivers &amp; prices</a><a href="/admin/logout" style="margin-left:auto">Log out</a></header>` : ''}
<main>${body}</main></body></html>`);
}

function loginPage(msg = '') {
  return page('Log in', `<div class="box" style="max-width:360px;margin:60px auto"><h1>uk4drivers admin</h1>
  ${msg ? `<p style="color:var(--bad)">${esc(msg)}</p>` : ''}
  <form method="post" action="/admin/login"><p><input type="password" name="password" placeholder="Admin password" autofocus required style="width:100%"></p><button>Log in</button></form></div>`, false);
}

export async function handleAdmin(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, '') || '/admin';
  const method = request.method;

  // Basic CSRF protection: POSTs must come from our own pages
  if (method === 'POST') {
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) return html('Forbidden', 403);
  }

  if (path === '/admin/login') {
    if (method === 'GET') return loginPage();
    const form = await request.formData();
    const ok = env.ADMIN_PASSWORD && safeEqual(await sha256Hex(String(form.get('password') || '')), await sha256Hex(env.ADMIN_PASSWORD));
    if (!ok) { await new Promise((r) => setTimeout(r, 800)); await logEvent(env, 'admin_login_failed', request.headers.get('cf-connecting-ip') || ''); return loginPage('Wrong password'); }
    return redirect('/admin', { 'set-cookie': `${COOKIE}=${await makeSession(env)}; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_HOURS * 3600}` });
  }
  if (path === '/admin/logout') return redirect('/admin/login', { 'set-cookie': `${COOKIE}=; Path=/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0` });

  if (!(await isAuthed(request, env))) return redirect('/admin/login');

  const DB = env.DB;
  const all = async (sql, ...b) => (await DB.prepare(sql).bind(...b).all()).results;
  const one = (sql, ...b) => DB.prepare(sql).bind(...b).first();
  const form = method === 'POST' ? await request.formData().catch(() => null) : null;
  const f = (k) => String(form?.get(k) ?? '').trim();

  // ---------- Dashboard ----------
  if (path === '/admin') {
    const s = await one(`SELECT
      (SELECT COUNT(*) FROM licences WHERE source='stripe') AS sold,
      (SELECT COALESCE(SUM(amount_pence),0) FROM orders) AS revenue,
      (SELECT COUNT(*) FROM licences WHERE status='active' AND controller_mac IS NOT NULL) AS activated,
      (SELECT COUNT(*) FROM licences WHERE status='active' AND controller_mac IS NULL) AS unused,
      (SELECT COUNT(DISTINCT customer_email) FROM licences WHERE customer_email IS NOT NULL) AS customers,
      (SELECT COUNT(*) FROM trials) AS trials`);
    await ensureMessagesTable(env);
    const unread = (await one('SELECT COUNT(*) AS n FROM messages WHERE handled = 0')).n;
    await ensureDealerTables(env);
    const dealersAll = await all('SELECT * FROM dealers');
    const dealersActive = dealersAll.filter((d) => dealerActive(d) && ['active', 'trialing', 'past_due'].includes(d.sub_status));
    const mrr = dealersActive.reduce((a, d) => a + (d.plan === 'annual' ? planPrice(env, 'annual') / 12 : planPrice(env, 'monthly')), 0);
    const byProduct = await all(`SELECT p.name, p.code,
      (SELECT COUNT(*) FROM licences l WHERE l.product_code=p.code AND l.source='stripe') AS sold,
      (SELECT COALESCE(SUM(amount_pence),0) FROM licences l WHERE l.product_code=p.code) AS revenue,
      (SELECT COUNT(*) FROM trials t WHERE t.product_code=p.code) AS trials FROM products p ORDER BY p.name`);
    const ev = await all('SELECT * FROM events ORDER BY id DESC LIMIT 25');
    const testCount = (await one("SELECT COUNT(*) AS n FROM licences WHERE stripe_session_id LIKE 'cs_test_%'")).n;
    const testOrders = (await one("SELECT COUNT(*) AS n, COALESCE(SUM(amount_pence),0) AS p FROM orders WHERE stripe_session_id LIKE 'cs_test_%'"));
    return page('Dashboard', `<h1>Dashboard</h1>
      ${url.searchParams.get('cleaned') ? `<div class="box">✓ Removed ${esc(url.searchParams.get('cleaned'))} test licence(s).</div>` : ''}
      ${testCount || testOrders.n ? `<div class="box" style="border-color:var(--warn)"><b>Test data:</b> ${testCount} licence(s) from ${testOrders.n} sandbox purchase(s) (${fmtGBP(testOrders.p)}) are included in these totals.
        <form class="inline" method="post" action="/admin/cleanup-test" onsubmit="return confirm('Delete all sandbox (test) purchases and their licences? Real sales are not affected.')" style="margin-left:10px"><button class="bad">Delete test purchases</button></form></div>` : ''}
      <div class="cards">
        <div class="card"><div class="n">${fmtGBP(s.revenue)}</div><div class="l">Total sales</div></div>
        <div class="card"><div class="n">${s.sold}</div><div class="l">Licences sold</div></div>
        <div class="card"><div class="n">${s.customers}</div><div class="l">Customers</div></div>
        <div class="card"><div class="n">${s.activated}</div><div class="l">Activated</div></div>
        <div class="card"><div class="n">${s.unused}</div><div class="l">Bought, not yet used</div></div>
        <div class="card"><div class="n">${s.trials}</div><div class="l">Trials started</div></div>
        <div class="card"><div class="n"><a href="/admin/messages" style="color:inherit">${unread}</a></div><div class="l">Messages to answer</div></div>
        <div class="card"><div class="n"><a href="/admin/dealers" style="color:inherit">${dealersActive.length}</a></div><div class="l">Paying dealers (${dealersAll.length} accounts)</div></div>
        <div class="card"><div class="n">${fmtGBP(Math.round(mrr))}</div><div class="l">Dealer income a month</div></div>
      </div>
      <h2>By driver</h2><table><tr><th>Driver</th><th>Sold</th><th>Revenue</th><th>Trials</th></tr>
      ${byProduct.map((p) => `<tr><td><a href="/admin/licences?product=${esc(p.code)}">${esc(p.name)}</a></td><td>${p.sold}</td><td>${fmtGBP(p.revenue)}</td><td>${p.trials}</td></tr>`).join('')}</table>
      <h2>Recent activity</h2><table><tr><th>When</th><th>What</th><th>Detail</th></tr>
      ${ev.map((e) => `<tr><td class="muted">${fmtDate(e.at)}</td><td>${esc(e.kind)}</td><td class="mono muted">${esc(e.detail)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">Nothing yet</td></tr>'}</table>`);
  }

  // ---------- Remove sandbox (test-mode) purchases ----------
  if (path === '/admin/cleanup-test' && method === 'POST') {
    const n = (await one("SELECT COUNT(*) AS n FROM licences WHERE stripe_session_id LIKE 'cs_test_%'")).n;
    await DB.batch([
      DB.prepare("DELETE FROM licences WHERE stripe_session_id LIKE 'cs_test_%'"),
      DB.prepare("DELETE FROM orders WHERE stripe_session_id LIKE 'cs_test_%'"),
    ]);
    await logEvent(env, 'admin_cleanup_test', { licences: n });
    return redirect('/admin?cleaned=' + n);
  }

  // ---------- Licences ----------
  if (path === '/admin/licences') {
    const q = (url.searchParams.get('q') || '').trim();
    const product = url.searchParams.get('product') || '';
    const like = `%${q}%`;
    await ensureControllersTable(env);
    const rows = await all(`SELECT l.*, p.name AS pname, c.project_code AS pcode FROM licences l JOIN products p ON p.code=l.product_code
      LEFT JOIN controllers c ON c.mac = l.controller_mac
      WHERE (?1 = '' OR l.licence_key LIKE ?2 OR l.customer_email LIKE ?2 OR l.customer_name LIKE ?2 OR l.controller_mac LIKE ?2 OR l.project_name LIKE ?2 OR c.project_code LIKE ?2)
        AND (?3 = '' OR l.product_code = ?3)
      ORDER BY l.id DESC LIMIT 500`, q, like, product);
    return page('Licences', `<h1>Licences</h1>
      <form method="get" class="inline"><input name="q" value="${esc(q)}" placeholder="Search key, email, name, project code, MAC" size="40">
      <input type="hidden" name="product" value="${esc(product)}"><button>Search</button></form>
      <table><tr><th>Key</th><th>Driver</th><th>Customer</th><th>Status</th><th>Controller / project</th><th>Last seen</th><th>Bought</th></tr>
      ${rows.map((l) => `<tr><td><a class="mono" href="/admin/licence/${l.id}">${esc(l.licence_key)}</a></td><td>${esc(l.pname)}</td>
        <td>${esc(l.customer_name || '')}<br><span class="muted">${esc(l.customer_email || '')}</span></td>
        <td><span class="tag ${esc(l.status)}">${esc(l.status)}</span>${l.source === 'manual' ? ' <span class="tag">manual</span>' : ''}${String(l.stripe_session_id || '').startsWith('cs_test_') ? ' <span class="tag">test</span>' : ''}</td>
        <td>${l.controller_mac ? `<span class="mono">${esc(l.pcode || l.controller_mac)}</span><br><span class="muted">${esc(l.project_name || l.controller_host || '')}</span>` : '<span class="muted">Not activated</span>'}</td>
        <td class="muted">${fmtDate(l.last_seen_at)}</td><td class="muted">${fmtDate(l.created_at)}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No licences</td></tr>'}</table>`);
  }

  const lm = path.match(/^\/admin\/licence\/(\d+)(?:\/(revoke|reinstate|unbind|notes|email|assign|delete))?$/);
  if (lm) {
    const id = Number(lm[1]);
    const l = await one('SELECT l.*, p.name AS pname FROM licences l JOIN products p ON p.code=l.product_code WHERE l.id = ?', id);
    if (!l) return page('Not found', '<h1>Licence not found</h1>');
    await ensureControllersTable(env);
    const pcode = l.controller_mac ? (await one('SELECT project_code FROM controllers WHERE mac = ?', l.controller_mac))?.project_code : null;
    if (method === 'POST' && lm[2]) {
      const act = lm[2];
      if (act === 'delete') {
        await DB.prepare('DELETE FROM licences WHERE id=?').bind(id).run();
        await logEvent(env, 'admin_delete', { key: l.licence_key });
        return redirect('/admin/licences');
      }
      if (act === 'revoke') await DB.prepare("UPDATE licences SET status='revoked' WHERE id=?").bind(id).run();
      if (act === 'reinstate') await DB.prepare("UPDATE licences SET status='active' WHERE id=?").bind(id).run();
      if (act === 'unbind') await DB.prepare('UPDATE licences SET controller_mac=NULL, controller_host=NULL, project_name=NULL, activated_at=NULL WHERE id=?').bind(id).run();
      if (act === 'notes') await DB.prepare('UPDATE licences SET notes=?, customer_name=?, customer_email=? WHERE id=?').bind(f('notes'), f('name') || null, f('email') || null, id).run();
      if (act === 'assign') {
        const pc = normaliseProjectCode(f('project_code'));
        if (l.controller_mac) await DB.prepare('UPDATE licences SET controller_mac=NULL WHERE id=?').bind(id).run();
        const r = await bindToProject(env, l.licence_key, pc);
        if (!r.ok) return page('Not found', `<h1>Project code not found</h1><p>No controller has checked in with <span class="mono">${esc(f('project_code'))}</span>.</p><p><a href="/admin/licence/${id}">Back</a></p>`);
      }
      if (act === 'email') await sendKeysEmail(env, { product: l.pname, email: l.customer_email, name: l.customer_name, keys: [l.licence_key] }).catch(() => {});
      await logEvent(env, 'admin_' + act, { key: l.licence_key });
      return redirect(`/admin/licence/${id}`);
    }
    const btn = (act, label, cls = '', confirmMsg = '') => `<form class="inline" method="post" action="/admin/licence/${id}/${act}" ${confirmMsg ? `onsubmit="return confirm('${confirmMsg}')"` : ''}><button class="${cls}">${label}</button></form>`;
    return page(l.licence_key, `<h1 class="mono">${esc(l.licence_key)}</h1>
      <div class="box grid2">
        <span class="muted">Driver</span><span>${esc(l.pname)}</span>
        <span class="muted">Status</span><span><span class="tag ${esc(l.status)}">${esc(l.status)}</span></span>
        <span class="muted">Customer</span><span>${esc(l.customer_name || '—')} &lt;${esc(l.customer_email || '—')}&gt;</span>
        <span class="muted">Source</span><span>${esc(l.source)} ${l.stripe_session_id ? `<span class="mono muted">${esc(l.stripe_session_id)}</span>` : ''}</span>
        <span class="muted">Paid</span><span>${fmtGBP(l.amount_pence)}</span>
        <span class="muted">Controller MAC</span><span class="mono">${esc(l.controller_mac || 'Not activated')}</span>
        <span class="muted">Project code</span><span class="mono">${esc(pcode || '—')}</span>
        <span class="muted">Controller / project</span><span>${esc(l.controller_host || '—')} / ${esc(l.project_name || '—')}</span>
        <span class="muted">Driver version</span><span>${esc(l.driver_version || '—')}</span>
        <span class="muted">Activated</span><span>${fmtDate(l.activated_at)}</span>
        <span class="muted">Last check-in</span><span>${fmtDate(l.last_seen_at)}</span>
        <span class="muted">Created</span><span>${fmtDate(l.created_at)}</span>
      </div>
      <div class="box">
        ${l.status === 'active' ? btn('revoke', 'Revoke licence', 'bad', 'Revoke this licence? The driver will stop working on the controller.') : btn('reinstate', 'Reinstate licence')}
        ${l.controller_mac ? btn('unbind', 'Release from controller (allow move)', 'ghost', 'Release this key so it can be activated on a different controller?') : ''}
        ${l.customer_email ? btn('email', 'Re-send key email', 'ghost') : ''}
        ${btn('delete', 'Delete licence', 'bad', 'Permanently delete this licence? Use Revoke instead for real customers.')}
      </div>
      <div class="box"><form class="inline" method="post" action="/admin/licence/${id}/assign">
        <span class="muted">Move to project code</span> <input name="project_code" placeholder="XXXX-XXXX" size="12" required> <button class="ghost">Assign</button></form></div>
      <div class="box"><form method="post" action="/admin/licence/${id}/notes">
        <p><input name="name" value="${esc(l.customer_name || '')}" placeholder="Customer name" size="30"> <input name="email" value="${esc(l.customer_email || '')}" placeholder="Customer email" size="34"></p>
        <p><textarea name="notes" rows="3" style="width:100%" placeholder="Notes">${esc(l.notes || '')}</textarea></p><button>Save</button></form></div>
      <p><a href="/admin/licences">← All licences</a></p>`);
  }

  // ---------- Customers ----------
  if (path === '/admin/customers') {
    const rows = await all(`SELECT customer_email AS email, MAX(customer_name) AS name, COUNT(*) AS n,
      SUM(CASE WHEN controller_mac IS NOT NULL THEN 1 ELSE 0 END) AS used, SUM(amount_pence) AS spent,
      GROUP_CONCAT(DISTINCT product_code) AS products, MAX(created_at) AS last
      FROM licences WHERE customer_email IS NOT NULL GROUP BY customer_email ORDER BY last DESC LIMIT 1000`);
    return page('Customers', `<h1>Customers</h1><table><tr><th>Customer</th><th>Drivers</th><th>Licences</th><th>Activated</th><th>Spent</th><th>Last purchase</th></tr>
      ${rows.map((c) => `<tr><td>${esc(c.name || '')}<br><a href="/admin/licences?q=${encodeURIComponent(c.email)}">${esc(c.email)}</a></td><td>${esc(c.products)}</td><td>${c.n}</td><td>${c.used}</td><td>${fmtGBP(c.spent)}</td><td class="muted">${fmtDate(c.last)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No customers yet</td></tr>'}</table>`);
  }

  // ---------- Controllers (every Licence Manager that has checked in) ----------
  if (path === '/admin/controllers') {
    await ensureControllersTable(env);
    const q = (url.searchParams.get('q') || '').trim();
    const like = `%${q}%`;
    const rows = await all(`SELECT c.*,
        (SELECT GROUP_CONCAT(t.product_code) FROM trials t WHERE t.controller_mac = c.mac) AS trials,
        (SELECT GROUP_CONCAT(l.product_code) FROM licences l WHERE l.controller_mac = c.mac AND l.status = 'active') AS licences
      FROM controllers c
      WHERE (?1 = '' OR c.project_code LIKE ?2 OR c.mac LIKE ?2 OR c.project_name LIKE ?2 OR c.controller_host LIKE ?2)
      ORDER BY c.last_seen DESC LIMIT 500`, q, like);
    return page('Controllers', `<h1>Controllers</h1>
      <p class="muted">Every controller whose Licence Manager has checked in, newest first. If a customer's controller is here but shows no trial for a driver, the Licence Manager is online but that driver hasn't registered with it.</p>
      <form method="get" class="inline"><input name="q" value="${esc(q)}" placeholder="Search project code, MAC, project name" size="40"><button>Search</button></form>
      <table><tr><th>Project code</th><th>Project / controller</th><th>MAC</th><th>Trials</th><th>Licences</th><th>First seen</th><th>Last check-in</th></tr>
      ${rows.map((c) => `<tr><td class="mono">${esc(c.project_code)}</td><td>${esc(c.project_name || '—')}<br><span class="muted">${esc(c.controller_host || '')}</span></td>
        <td class="mono muted">${esc(c.mac)}</td><td>${esc(c.trials || '—')}</td><td>${esc(c.licences || '—')}</td>
        <td class="muted">${fmtDate(c.first_seen)}</td><td class="muted">${fmtDate(c.last_seen)}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No controllers yet</td></tr>'}</table>`);
  }

  // ---------- Dealers ----------
  if (path === '/admin/dealers') {
    await ensureDealerTables(env);
    const rows = await all(`SELECT d.*, (SELECT COUNT(*) FROM dealer_projects p WHERE p.dealer_id = d.id AND p.removed_at IS NULL) AS projects
      FROM dealers d ORDER BY d.created_at DESC LIMIT 1000`);
    const st = (d) => d.blocked ? '<span class="tag revoked">blocked</span>'
      : dealerActive(d) ? `<span class="tag licensed">${d.comp_until > now() && !['active', 'trialing', 'past_due'].includes(d.sub_status) ? 'free access' : esc(d.sub_status)}</span>`
      : `<span class="tag ${d.paid_through ? 'expired' : ''}">${d.paid_through ? 'ended' : 'not subscribed'}</span>`;
    return page('Dealers', `<h1>Dealers</h1><p class="muted">Monthly ${fmtGBP(planPrice(env, 'monthly'))}, annual ${fmtGBP(planPrice(env, 'annual'))}. Projects added while subscribed stay licensed after cancelling (for drivers released before then).</p>
      <table><tr><th>Dealer</th><th>Plan</th><th>Status</th><th>Paid until</th><th>Projects</th><th>Signed up</th><th>Last sign-in</th></tr>
      ${rows.map((d) => `<tr><td><a href="/admin/dealer/${d.id}">${esc(d.company || '(no company)')}</a><br><span class="muted">${esc(d.name || '')} · ${esc(d.email)}</span>${d.email_verified_at ? '' : ' <span class="tag expired">email not verified</span>'}</td>
        <td>${esc(d.plan || '—')}</td><td>${st(d)}${d.cancel_at_period_end ? ' <span class="tag">cancelling</span>' : ''}</td><td class="muted">${fmtDate(Math.max(d.paid_through || 0, d.comp_until || 0) || null)}</td>
        <td>${d.projects}</td><td class="muted">${fmtDate(d.created_at)}</td><td class="muted">${fmtDate(d.last_login_at)}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No dealers yet</td></tr>'}</table>`);
  }
  const dm = path.match(/^\/admin\/dealer\/(\d+)(?:\/(comp|block|unblock|notes|unproject|delete|verify))?$/);
  if (dm) {
    await ensureDealerTables(env);
    await ensureControllersTable(env);
    const id = Number(dm[1]);
    const d = await one('SELECT * FROM dealers WHERE id = ?', id);
    if (!d) return page('Not found', '<h1>Dealer not found</h1>');
    if (method === 'POST' && dm[2]) {
      const act = dm[2];
      if (act === 'comp') {
        const months = Math.max(0, Math.min(36, Number(f('months')) || 0));
        await DB.prepare('UPDATE dealers SET comp_until = ? WHERE id = ?').bind(months ? Math.max(now(), d.comp_until || 0) + months * 30 * 86400 : 0, id).run();
      }
      if (act === 'verify') await DB.prepare('UPDATE dealers SET email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?').bind(now(), id).run();
      if (act === 'block') await DB.prepare('UPDATE dealers SET blocked = 1 WHERE id = ?').bind(id).run();
      if (act === 'unblock') await DB.prepare('UPDATE dealers SET blocked = 0 WHERE id = ?').bind(id).run();
      if (act === 'notes') await DB.prepare('UPDATE dealers SET notes = ? WHERE id = ?').bind(f('notes') || null, id).run();
      if (act === 'unproject') await DB.prepare('UPDATE dealer_projects SET removed_at = ? WHERE id = ? AND dealer_id = ?').bind(now(), Number(f('project')), id).run();
      if (act === 'delete') {
        await DB.batch([DB.prepare('DELETE FROM dealer_sessions WHERE dealer_id = ?').bind(id), DB.prepare('UPDATE dealer_projects SET removed_at = ? WHERE dealer_id = ? AND removed_at IS NULL').bind(now(), id), DB.prepare('DELETE FROM dealers WHERE id = ?').bind(id)]);
        await logEvent(env, 'admin_dealer_delete', { id, email: d.email });
        return redirect('/admin/dealers');
      }
      await logEvent(env, 'admin_dealer_' + act, { id });
      return redirect('/admin/dealer/' + id);
    }
    const projects = await all(`SELECT p.*, c.project_name, c.controller_host, c.last_seen, c.mac FROM dealer_projects p LEFT JOIN controllers c ON c.project_code = p.project_code
      WHERE p.dealer_id = ? ORDER BY p.removed_at IS NOT NULL, p.added_at DESC`, id);
    const btn = (act, label, cls = '', confirmMsg = '', extra = '') => `<form class="inline" method="post" action="/admin/dealer/${id}/${act}" ${confirmMsg ? `onsubmit="return confirm('${confirmMsg}')"` : ''}>${extra}<button class="${cls}">${label}</button></form>`;
    return page(d.company || d.email, `<h1>${esc(d.company || d.email)}</h1>
      <div class="box grid2">
        <span class="muted">Contact</span><span>${esc(d.name || '—')} · <a href="mailto:${esc(d.email)}">${esc(d.email)}</a>${d.phone ? ' · ' + esc(d.phone) : ''} ${d.email_verified_at ? '<span class="tag licensed">email verified</span>' : '<span class="tag expired">email not verified</span>'}</span>
        <span class="muted">Status</span><span>${d.blocked ? '<span class="tag revoked">blocked</span>' : dealerActive(d) ? '<span class="tag licensed">active</span>' : '<span class="tag expired">not active</span>'} Stripe: ${esc(d.sub_status)}${d.cancel_at_period_end ? ' (cancelling)' : ''}</span>
        <span class="muted">Plan</span><span>${esc(d.plan || '—')}</span>
        <span class="muted">Paid until</span><span>${fmtDate(d.paid_through || null)}</span>
        <span class="muted">Free access until</span><span>${fmtDate(d.comp_until || null)}</span>
        <span class="muted">Stripe</span><span class="mono">${esc(d.stripe_customer_id || '—')} ${esc(d.stripe_subscription_id || '')}</span>
        <span class="muted">Signed up / last sign-in</span><span>${fmtDate(d.created_at)} / ${fmtDate(d.last_login_at)}</span>
      </div>
      <div class="box">
        ${d.email_verified_at ? '' : btn('verify', 'Mark email verified', 'ghost', 'Mark this email as verified without a code?')}
        ${btn('comp', 'Give free access', 'ghost', '', '<input name="months" value="1" size="3"> months ')}
        ${d.comp_until > now() ? btn('comp', 'End free access', 'ghost', 'End the free access now?', '<input type="hidden" name="months" value="0">') : ''}
        ${d.blocked ? btn('unblock', 'Unblock') : btn('block', 'Block dealer', 'bad', 'Block this dealer? They cannot sign in and their projects stop being licensed by the subscription.')}
        ${btn('delete', 'Delete account', 'bad', 'Delete this dealer account? Their projects stop being licensed by the subscription. Cancel any Stripe subscription first.')}
      </div>
      <h2>Projects</h2><table><tr><th>Customer</th><th>Project code</th><th>Controller</th><th>Added</th><th></th></tr>
      ${projects.map((p) => `<tr style="${p.removed_at ? 'opacity:.5' : ''}"><td>${esc(p.customer_name || '')}<br><span class="muted">${esc([p.customer_email, p.customer_phone, p.site_address].filter(Boolean).join(' · '))}</span></td>
        <td class="mono">${esc(p.project_code)}</td><td>${esc(p.project_name || p.controller_host || '—')}<br><span class="muted mono">${esc(p.mac || '')}</span> <span class="muted">seen ${fmtDate(p.last_seen)}</span></td>
        <td class="muted">${fmtDate(p.added_at)}${p.removed_at ? '<br>removed ' + fmtDate(p.removed_at) : ''}</td>
        <td>${p.removed_at ? '' : btn('unproject', 'Remove', 'ghost', 'Remove this project from the dealer?', `<input type="hidden" name="project" value="${p.id}">`)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No projects</td></tr>'}</table>
      <div class="box" style="margin-top:14px"><form method="post" action="/admin/dealer/${id}/notes"><p><textarea name="notes" rows="3" style="width:100%" placeholder="Notes">${esc(d.notes || '')}</textarea></p><button>Save notes</button></form></div>
      <p><a href="/admin/dealers">← All dealers</a></p>`);
  }

  // ---------- Messages from the contact form ----------
  if (path === '/admin/messages') {
    await ensureMessagesTable(env);
    if (method === 'POST') {
      const id = Number(f('id'));
      if (f('action') === 'done') await DB.prepare('UPDATE messages SET handled = 1 WHERE id = ?').bind(id).run();
      if (f('action') === 'undo') await DB.prepare('UPDATE messages SET handled = 0 WHERE id = ?').bind(id).run();
      return redirect('/admin/messages');
    }
    const rows = await all('SELECT * FROM messages ORDER BY handled, id DESC LIMIT 300');
    return page('Messages', `<h1>Messages</h1>
      ${rows.map((m) => `<div class="box" style="${m.handled ? 'opacity:.55' : ''}">
        <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><div><b>${esc(m.name)}</b> &lt;<a href="mailto:${esc(m.email)}">${esc(m.email)}</a>&gt; · <span class="tag">${esc(m.topic)}</span>
        ${m.licence_key ? ` · <a class="mono" href="/admin/licences?q=${encodeURIComponent(m.licence_key)}">${esc(m.licence_key)}</a>` : ''}</div>
        <span class="muted">${fmtDate(m.created_at)}${m.emailed ? ' · emailed' : ''}</span></div>
        <p style="white-space:pre-wrap;margin:10px 0">${esc(m.message)}</p>
        <form class="inline" method="post"><input type="hidden" name="id" value="${m.id}"><input type="hidden" name="action" value="${m.handled ? 'undo' : 'done'}"><button class="ghost">${m.handled ? 'Mark as not done' : 'Mark as done'}</button></form>
        <a class="muted" href="mailto:${esc(m.email)}?subject=${encodeURIComponent('Re: ' + m.topic)}">Reply by email</a></div>`).join('') || '<p class="muted">No messages yet.</p>'}`);
  }

  // ---------- Trials ----------
  if (path === '/admin/trials') {
    if (method === 'POST') {
      const mac = f('mac'), code = f('product');
      if (f('action') === 'extend') await DB.prepare('UPDATE trials SET extra_days = extra_days + ? WHERE controller_mac=? AND product_code=?').bind(Math.max(1, Math.min(365, Number(f('days')) || 7)), mac, code).run();
      if (f('action') === 'reset') await DB.prepare('UPDATE trials SET started_at=?, extra_days=0 WHERE controller_mac=? AND product_code=?').bind(now(), mac, code).run();
      if (f('action') === 'end') await DB.prepare('UPDATE trials SET started_at=?, extra_days=0 WHERE controller_mac=? AND product_code=?').bind(0, mac, code).run();
      if (f('action') === 'delete') await DB.prepare('DELETE FROM trials WHERE controller_mac=? AND product_code=?').bind(mac, code).run();
      await logEvent(env, 'admin_trial_' + f('action'), { mac, code });
      return redirect('/admin/trials');
    }
    const rows = await all(`SELECT t.*, p.name AS pname, p.trial_days,
      EXISTS(SELECT 1 FROM licences l WHERE l.controller_mac=t.controller_mac AND l.product_code=t.product_code AND l.status='active') AS bought
      FROM trials t JOIN products p ON p.code=t.product_code ORDER BY t.started_at DESC LIMIT 1000`);
    const t = now();
    return page('Trials', `<h1>Trials</h1><table><tr><th>Controller MAC</th><th>Project</th><th>Driver</th><th>Started</th><th>Status</th><th>Last seen</th><th></th></tr>
      ${rows.map((r) => {
        const left = Math.max(0, Math.ceil((r.started_at + (r.trial_days + r.extra_days) * 86400 - t) / 86400));
        const st = r.bought ? '<span class="tag licensed">bought</span>' : left > 0 ? `<span class="tag trial">${left} days left</span>` : '<span class="tag expired">expired</span>';
        return `<tr><td class="mono">${esc(r.controller_mac)}</td><td>${esc(r.project_name || r.controller_host || '')}</td><td>${esc(r.pname)}</td><td class="muted">${fmtDate(r.started_at)}</td><td>${st}</td><td class="muted">${fmtDate(r.last_seen_at)}</td>
        <td>${r.bought ? '' : `<form class="inline" method="post"><input type="hidden" name="mac" value="${esc(r.controller_mac)}"><input type="hidden" name="product" value="${esc(r.product_code)}"><input type="hidden" name="action" value="extend"><input name="days" value="7" size="3"> <button class="ghost">Extend</button></form>
        <form class="inline" method="post"><input type="hidden" name="mac" value="${esc(r.controller_mac)}"><input type="hidden" name="product" value="${esc(r.product_code)}"><input type="hidden" name="action" value="reset"><button class="ghost">Restart 14 days</button></form>
        ${left > 0 ? `<form class="inline" method="post" onsubmit="return confirm('End this trial now? The driver will stop working on that controller at its next check.')"><input type="hidden" name="mac" value="${esc(r.controller_mac)}"><input type="hidden" name="product" value="${esc(r.product_code)}"><input type="hidden" name="action" value="end"><button class="bad">End trial now</button></form>` : ''}`}
        <form class="inline" method="post" onsubmit="return confirm('Delete this trial record? If the driver is still installed on that controller, a new 14-day trial will start at its next check. Use End trial now to stop it instead.')"><input type="hidden" name="mac" value="${esc(r.controller_mac)}"><input type="hidden" name="product" value="${esc(r.product_code)}"><input type="hidden" name="action" value="delete"><button class="ghost">Delete</button></form></td></tr>`;
      }).join('') || '<tr><td colspan="7" class="muted">No trials yet</td></tr>'}</table>`);
  }

  // ---------- Issue a licence manually (freebies, beta testers, bank transfer sales) ----------
  if (path === '/admin/issue') {
    const products = await all('SELECT * FROM products ORDER BY name');
    if (method === 'POST') {
      const code = f('product');
      if (!products.find((p) => p.code === code)) return redirect('/admin/issue');
      const qty = Math.max(1, Math.min(50, Number(f('qty')) || 1));
      const amount = Math.round((Number(f('amount')) || 0) * 100);
      const keys = []; const stmts = [];
      for (let i = 0; i < qty; i++) {
        const k = newLicenceKey(); keys.push(k);
        stmts.push(DB.prepare("INSERT INTO licences (licence_key, product_code, status, customer_email, customer_name, source, amount_pence, notes, created_at) VALUES (?, ?, 'active', ?, ?, 'manual', ?, ?, ?)")
          .bind(k, code, f('email') || null, f('name') || null, amount, f('notes') || null, now()));
      }
      await DB.batch(stmts);
      await logEvent(env, 'admin_issue', { code, qty, email: f('email') });
      let bound = null;
      if (f('project_code')) bound = await bindToProject(env, keys[0], normaliseProjectCode(f('project_code')));
      if (form.get('send') && f('email')) await sendKeysEmail(env, { product: products.find((p) => p.code === code).name, email: f('email'), name: f('name'), keys }).catch(() => {});
      return page('Issued', `<h1>Licence${qty > 1 ? 's' : ''} issued</h1>
        ${bound ? (bound.ok ? `<div class="box">✓ The first licence is linked to project ${esc(bound.code)}${bound.name ? ' (' + esc(bound.name) + ')' : ''} and will activate by itself.</div>` : `<div class="box" style="border-color:var(--bad)">Project code not found, so the licence isn't linked. Use Activate or "Move to project code".</div>`) : ''}<div class="box">${keys.map((k) => `<div class="mono" style="font-size:17px">${k}</div>`).join('')}</div><p><a href="/admin/issue">Issue more</a> · <a href="/admin/licences">All licences</a></p>`);
    }
    return page('Issue licence', `<h1>Issue a licence</h1><p class="muted">For beta testers, free copies, or sales paid another way.</p>
      <form method="post" class="box grid2">
        <span>Driver</span><select name="product">${products.map((p) => `<option value="${esc(p.code)}">${esc(p.name)}</option>`).join('')}</select>
        <span>Customer name</span><input name="name">
        <span>Customer email</span><input name="email" type="email">
        <span>Project code</span><input name="project_code" placeholder="Optional: XXXX-XXXX, links it straight away">
        <span>How many</span><input name="qty" type="number" value="1" min="1" max="50">
        <span>Amount paid (£)</span><input name="amount" value="0">
        <span>Notes</span><input name="notes" placeholder="e.g. beta tester">
        <span></span><label><input type="checkbox" name="send" value="1"> Email the key to the customer</label>
        <span></span><span><button>Issue</button></span>
      </form>`);
  }

  // ---------- Products / prices ----------
  if (path === '/admin/products') {
    if (method === 'POST') {
      const code = f('code').toLowerCase().replace(/[^a-z0-9_]/g, '');
      if (code) {
        await DB.prepare(`INSERT INTO products (code, name, price_pence, active, trial_days, created_at) VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(code) DO UPDATE SET name=excluded.name, price_pence=excluded.price_pence, active=excluded.active, trial_days=excluded.trial_days`)
          .bind(code, f('name') || code, Math.round((Number(f('price')) || 79) * 100), form.get('active') ? 1 : 0, Math.max(0, Number(f('trial_days')) || 14), now()).run();
        await logEvent(env, 'admin_product', { code });
      }
      return redirect('/admin/products');
    }
    const rows = await all('SELECT * FROM products ORDER BY name');
    const row = (p = {}) => `<form method="post" class="box" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <input name="code" value="${esc(p.code || '')}" placeholder="code e.g. ring" size="10" ${p.code ? 'readonly' : ''}>
      <input name="name" value="${esc(p.name || '')}" placeholder="Name shown to customers" size="30">
      £<input name="price" value="${p.price_pence != null ? (p.price_pence / 100).toFixed(2) : '79.00'}" size="6">
      Trial days <input name="trial_days" value="${p.trial_days ?? 14}" size="3">
      <label><input type="checkbox" name="active" value="1" ${p.active !== 0 ? 'checked' : ''}> On sale</label>
      <button>${p.code ? 'Save' : 'Add driver'}</button></form>`;
    return page('Drivers & prices', `<h1>Drivers &amp; prices</h1><p class="muted">The code must match PRODUCT_CODE inside the driver.</p>${rows.map(row).join('')}<h2>Add a new driver</h2>${row()}`);
  }

  return page('Not found', '<h1>Not found</h1>');
}
