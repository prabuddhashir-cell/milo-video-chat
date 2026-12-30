// Milo Neon: creator apply, admin approval, login, online/offline
const crypto = require('crypto');

const { SUPABASE_URL, SUPABASE_KEY, ADMIN_KEY } = process.env;
const fails = new Map();

const esc = t => String(t).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');

async function db(query, method = 'GET', body) {
  const headers = { apikey: SUPABASE_KEY, 'Content-Type': 'application/json' };
  if (SUPABASE_KEY.startsWith('eyJ')) headers.Authorization = 'Bearer ' + SUPABASE_KEY;
  const r = await fetch(`${SUPABASE_URL}/rest/v1/creators${query}`, {
    method, headers, body: body && JSON.stringify(body)
  });
  if (!r.ok) throw Object.assign(new Error('DB ' + r.status + ' ' + await r.text()), { status: r.status });
  return method === 'GET' ? r.json() : null;
}

const hash = (pass, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pass, salt, 32).toString('hex');

const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

function login(req) {
  const t = Buffer.from(String(req.headers.authorization || '').split(' ')[1] || '', 'base64').toString();
  const i = t.indexOf(':');
  return { user: t.slice(0, i).trim().toLowerCase(), pass: t.slice(i + 1) };
}

function page(res, html, code = 200) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Milo Neon Creator</title>
<style>body{max-width:420px;margin:auto;padding:16px;background:#140f2e;color:#fff;font:16px system-ui}
input,button{font:inherit;padding:12px;border:0;border-radius:12px;margin:4px 0}input:not([type=checkbox]){width:100%;box-sizing:border-box}
button{background:#ffc43d;color:#140f2e;font-weight:700}a{color:#ffc43d}</style>${html}`);
}

function ask(res, realm) {
  res.writeHead(401, { 'WWW-Authenticate': `Basic realm="${realm}", charset="UTF-8"`, 'Content-Type': 'text/plain' });
  res.end('Login zaroori hai');
}

const form = req => new Promise((ok, no) => {
  let b = '';
  req.on('data', d => { b += d; if (b.length > 5000) { req.destroy(); no(new Error('bada')); } });
  req.on('end', () => ok(new URLSearchParams(b)));
});

const go = (res, to) => { res.writeHead(303, { Location: to }); res.end(); };

async function route(req, res, url) {
  const p = url.pathname, post = req.method === 'POST';
  if (!SUPABASE_URL || !SUPABASE_KEY) return page(res, 'Creator system abhi set nahi hai', 503);
  if (post && req.headers['sec-fetch-site'] !== 'same-origin') return page(res, 'Mana hai', 403);

  if (p === '/admin/creators') {
    if (!ADMIN_KEY) return page(res, 'ADMIN_KEY set nahi hai', 404);
    if (login(req).pass !== ADMIN_KEY) return ask(res, 'Milo Admin');
    if (post) {
      const f = await form(req), id = f.get('id'), status = f.get('status');
      if (/^[0-9a-f-]{36}$/.test(id) && ['approved', 'rejected'].includes(status))
        await db('?id=eq.' + id, 'PATCH', { status, online: false });
      return go(res, p);
    }
    const list = await db('?select=id,username,name,contact,status,online&order=created_at.desc&limit=200');
    return page(res, '<h1>Creators</h1>' + (list.map(c => `<p><b>${esc(c.name)}</b> (${esc(c.username)})<br>${esc(c.contact)}<br>${c.status}${c.online ? ', online' : ''}
<form method="post"><input type="hidden" name="id" value="${c.id}"><button name="status" value="approved">Approve</button> <button name="status" value="rejected">Reject</button></form>`).join('') || 'Koi application nahi'));
  }

  if (p === '/creator/apply' && post) {
    const f = await form(req);
    const username = (f.get('username') || '').trim().toLowerCase();
    const pass = f.get('password') || '', name = (f.get('name') || '').trim(), contact = (f.get('contact') || '').trim();
    if (!/^[a-z0-9_]{3,20}$/.test(username) || pass.length < 8 || pass.length > 100 || !name || name.length > 30 || !contact || contact.length > 80 || !f.get('age'))
      return page(res, 'Form poora aur sahi bharo. <a href="/creator">Wapas</a>', 400);
    if ((await db('?select=id&status=eq.pending&limit=100')).length >= 100)
      return page(res, 'Abhi applications band hain', 429);
    try { await db('', 'POST', { username, pass_hash: hash(pass), name, contact }); }
    catch (e) { if (e.status === 409) return page(res, 'Ye username le liya gaya hai. <a href="/creator">Wapas</a>', 409); throw e; }
    return page(res, 'Application mil gayi. Approve hone ke baad <a href="/creator/me">login karo</a>.');
  }

  if (p === '/creator/me') {
    const { user, pass } = login(req);
    if (!/^[a-z0-9_]{3,20}$/.test(user)) return ask(res, 'Milo Creator');
    const f = fails.get(user);
    if (f && f.n >= 10 && Date.now() < f.until) return page(res, '15 minute baad try karo', 429);
    const [c] = await db('?username=eq.' + user);
    if (!c || !same(hash(pass, c.pass_hash.split(':')[0]), c.pass_hash)) {
      fails.set(user, { n: f && Date.now() < f.until ? f.n + 1 : 1, until: Date.now() + 900000 });
      return ask(res, 'Milo Creator');
    }
    fails.delete(user);
    if (c.status !== 'approved') return page(res, c.status === 'pending' ? 'Approval ka wait karo' : 'Application reject hui');
    if (post) {
      await db('?id=eq.' + c.id, 'PATCH', { online: (await form(req)).get('online') === '1' });
      return go(res, p);
    }
    return page(res, `<h1>Namaste ${esc(c.name)}</h1><p>Status: <b>${c.online ? 'Online' : 'Offline'}</b></p>
<form method="post"><button name="online" value="${c.online ? 0 : 1}">${c.online ? 'Offline jao' : 'Online jao'}</button></form>
<p>Aapka hissa: ${c.share_percent}%</p>`);
  }

  if (p === '/creator') return page(res, `<h1>Creator bano</h1><form method="post" action="/creator/apply">
<input name="name" placeholder="Naam" maxlength="30" required>
<input name="username" placeholder="Username (a-z, 0-9, _)" pattern="[a-z0-9_]{3,20}" required>
<input name="password" type="password" placeholder="Password (8+ akshar)" minlength="8" maxlength="100" required>
<input name="contact" placeholder="Phone ya email" maxlength="80" required>
<label><input type="checkbox" name="age" required> Main 18+ hoon aur nudity ya sexual content nahi karunga/karungi</label><br>
<button>Apply karo</button></form><p><a href="/creator/me">Pehle se approve ho? Login</a></p>`);

  page(res, 'Page nahi mila', 404);
}

module.exports = (req, res, url) => {
  if (!/^\/(creator(\/.*)?|admin\/creators)$/.test(url.pathname)) return false;
  route(req, res, url).catch(e => {
    console.error(e.message);
    if (!res.headersSent) page(res, 'Kuch gadbad hui, dobara try karo', 500);
  });
  return true;
};
