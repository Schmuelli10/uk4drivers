// Contact form: saves the message (visible in /admin/messages) and emails it to the owner via Resend
import { json, now, esc, logEvent, sha256Hex } from './lib.js';

const TOPICS = ['General question', 'Licence help', 'Driver support', 'Driver request', 'Other'];

export async function ensureMessagesTable(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, topic TEXT, licence_key TEXT,
    message TEXT, ip_hash TEXT, emailed INTEGER NOT NULL DEFAULT 0, handled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`).run();
}

export async function handleContact(request, env) {
  const form = await request.formData().catch(() => null);
  if (!form) return json({ ok: false, error: 'Please fill in the form.' }, 400);
  const f = (k, n = 200) => String(form.get(k) || '').trim().slice(0, n);

  // Honeypot: real people never fill this hidden field
  if (f('website')) return json({ ok: true });

  const name = f('name', 100), email = f('email', 200), topic = TOPICS.includes(f('topic')) ? f('topic') : 'Other';
  const key = f('licence_key', 40), message = f('message', 5000);
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || message.length < 5) {
    return json({ ok: false, error: 'Please enter your name, a valid email address and a message.' }, 400);
  }

  await ensureMessagesTable(env);
  const ipHash = (await sha256Hex('ip|' + (request.headers.get('cf-connecting-ip') || '') + '|' + (env.ADMIN_SESSION_SECRET || ''))).slice(0, 24);
  const recent = await env.DB.prepare('SELECT COUNT(*) AS n FROM messages WHERE ip_hash = ? AND created_at > ?').bind(ipHash, now() - 3600).first();
  if ((recent?.n || 0) >= 5) return json({ ok: false, error: 'Too many messages – please try again later.' }, 429);

  const ins = await env.DB.prepare('INSERT INTO messages (name, email, topic, licence_key, message, ip_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .bind(name, email, topic, key || null, message, ipHash, now()).run();

  let emailed = false;
  if (env.RESEND_API_KEY && env.EMAIL_FROM && env.CONTACT_TO) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        from: env.EMAIL_FROM, to: [env.CONTACT_TO], reply_to: email,
        subject: `[uk4drivers] ${topic} – ${name}`,
        html: `<p><b>From:</b> ${esc(name)} &lt;${esc(email)}&gt;<br><b>Topic:</b> ${esc(topic)}${key ? `<br><b>Licence key:</b> ${esc(key)}` : ''}</p>
               <p style="white-space:pre-wrap">${esc(message)}</p><p style="color:#888">Reply to this email to answer ${esc(name)} directly.</p>`,
      }),
    }).catch(() => null);
    emailed = !!res?.ok;
    if (emailed) await env.DB.prepare('UPDATE messages SET emailed = 1 WHERE id = ?').bind(ins.meta?.last_row_id ?? 0).run().catch(() => {});
  }
  await logEvent(env, 'contact', { topic, emailed });
  return json({ ok: true });
}
