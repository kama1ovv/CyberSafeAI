// Only fixed verification messages. Never accept a subject, sender, link or message from the client.
const subjects = {
  register: 'Регистрация в деморежиме',
  change: 'Смена адреса электронной почты',
  reset: 'Восстановление пароля',
  verify: 'Подтверждение почты',
};
const response = (status, ok = false) => Response.json({ok}, {
  status, headers: {'Cache-Control': 'no-store'},
});
const enc = new TextEncoder();

function randomCode() {
  let value;
  do {
    value = crypto.getRandomValues(new Uint32Array(1))[0];
  } while (value >= 4294000000);
  return String(value % 1000000).padStart(6, '0');
}

function canonical(email) {
  const [local, domain] = email.split('@');
  if (domain === 'gmail.com' || domain === 'googlemail.com') {
    return local.split('+')[0].replaceAll('.', '') + '@gmail.com';
  }
  return local.split('+')[0] + '@' + domain;
}

async function handle(req, env) {
  if (!env.DB || !env.BREVO_KEY || !env.SENDER) return response(503);
  const path = new URL(req.url).pathname;
  if (req.method !== 'POST' || !['/send', '/verify'].includes(path)) return response(404);
  if (req.headers.get('content-type') !== 'application/json' ||
      !(Number(req.headers.get('content-length')) > 0 && Number(req.headers.get('content-length')) <= 1024))
    return response(400);
  let data;
  try { data = await req.json(); } catch { return response(400); }
  const {id, purpose, email, code} = data || {};
  if (typeof id !== 'string' || !/^[a-f0-9]{64}$/.test(id) ||
      typeof purpose !== 'string' || !Object.hasOwn(subjects, purpose) ||
      typeof email !== 'string' || email.length > 254 || email !== email.trim() ||
      !/^[a-z0-9_+.-]{1,64}@[a-z0-9.-]+\.[a-z]{2,63}$/.test(email) ||
      email.endsWith('@example.org') || email.includes('..')) return response(400);
  const key = await crypto.subtle.importKey('raw', enc.encode('CyberSafe demo OTP v1:' + env.BREVO_KEY),
    {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  async function hash(value) {
    const mac = await crypto.subtle.sign('HMAC', key, enc.encode(value));
    return btoa(String.fromCharCode(...new Uint8Array(mac)));
  }
  const now = Math.floor(Date.now()/1000);
  const sign = pin => hash(JSON.stringify([id, purpose, email, pin]));
  if (path === '/verify') {
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return response(400);
    // Consume on success in the same statement, including concurrent retries.
    const row = await env.DB.prepare(`UPDATE codes
      SET attempts = attempts + 1, used = (digest = ?)
      WHERE id = ? AND purpose = ? AND used = 0 AND attempts < 5 AND issued > ?
      RETURNING used`).bind(await sign(code), id, purpose, now-600).first();
    return response(200, row?.used === 1);
  }

  const address = await hash('mail:' + canonical(email));
  const ip = await hash('ip:' + (req.headers.get('CF-Connecting-IP') || 'local'));
  const pin = randomCode();
  // Reserve the send atomically. Failed deliveries count too. Never exceed 50 per rolling day.
  const result = await env.DB.prepare(`INSERT OR IGNORE INTO codes(id,recipient,origin,purpose,issued,digest)
    SELECT ?,?,?,?,?,? WHERE
      (SELECT count(*) FROM codes WHERE issued > ?) < 50
      AND (SELECT count(*) FROM codes WHERE recipient = ? AND issued > ?) < 5
      AND (SELECT count(*) FROM codes WHERE origin = ? AND issued > ?) < 10
      AND NOT EXISTS (SELECT 1 FROM codes WHERE recipient = ? AND issued > ?)
    RETURNING id`).bind(id,address,ip,purpose,now,await sign(pin),now-86400,
      address,now-86400,ip,now-3600,address,now-90).first();
  if (!result) return response(429);
  await env.DB.prepare('DELETE FROM codes WHERE issued <= ?').bind(now-86400).run();
  const heading = subjects[purpose];
  const note = 'Код действует 10 минут. Введите его только в приложении CyberSafe AI. ' +
    'Не передавайте код другим людям. Если вы не делали запрос, проигнорируйте письмо.';
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST', redirect: 'error',
    headers: {'api-key':env.BREVO_KEY, 'content-type':'application/json', 'accept':'application/json'},
    body: JSON.stringify({sender:{email:env.SENDER,name:'CyberSafe AI'},to:[{email}],
      subject:'CyberSafe AI — '+heading,
      textContent:heading+' · CyberSafe AI\n\n'+pin+'\n\n'+note,
      htmlContent:`<div style="padding:30px 12px;background:#f2f2f4;font:16px Arial;color:#18181b">
        <div style="max-width:460px;margin:auto;padding:28px;border-radius:22px;background:#fff">
        <strong>CyberSafe AI <span style="color:#00ac67">✓</span></strong>
        <p style="font-size:21px">${heading}</p>
        <div style="border-radius:16px;background:#18181b;color:#fff;text-align:center;padding:20px;font:bold 30px monospace;letter-spacing:6px">${pin}</div>
        <p style="line-height:1.55">${note}</p><small>Учебный режим · CyberSafe AI</small></div></div>`})
  });
  return res.ok ? response(200,true) : response(502);
}

export default {
  async fetch(request,env) {
    try { return await handle(request,env); }
    catch { return response(503); }
  },
  async scheduled(event,env) {
    await env.DB.prepare('DELETE FROM codes WHERE issued <= ?')
      .bind(Math.floor(event.scheduledTime/1000)-86400).run();
  }
};
