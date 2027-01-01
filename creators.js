// Milo Neon: creator apply, admin approval, login, online/offline
const crypto = require('crypto');
const { token, db: api } = require('./calls');

const { SUPABASE_URL, SUPABASE_KEY, ADMIN_KEY } = process.env;
const fails = new Map();
const { shell, stats, adminCheck } = require('./dash');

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

function page(res, html, code = 200, role, path) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(shell(html, role, path));
}

function ask(res, realm) {
  res.writeHead(401, { 'WWW-Authenticate': `Basic realm="${realm}", charset="UTF-8"`, 'Content-Type': 'text/plain' });
  res.end('Login zaroori hai');
}

const form = (req, max = 5000) => new Promise((ok, no) => {
  let b = '';
  req.on('data', d => { b += d; if (b.length > max) { req.destroy(); no(new Error('bada')); } });
  req.on('end', () => ok(new URLSearchParams(b)));
});

const go = (res, to) => { res.writeHead(303, { Location: to }); res.end(); };

async function route(req, res, url) {
  const p = url.pathname, post = req.method === 'POST';
  if (!SUPABASE_URL || !SUPABASE_KEY) return page(res, 'Creator system abhi set nahi hai', 503);
  if (post && req.headers['sec-fetch-site'] !== 'same-origin') return page(res, 'Mana hai', 403);

  if (p === '/admin/creators') {
    if (!ADMIN_KEY) return page(res, 'ADMIN_KEY set nahi hai', 404);
    const a = adminCheck(req, login(req).pass, ADMIN_KEY);
    if (a === 'locked') return page(res, '15 minute baad try karo', 429);
    if (a !== 'ok') return ask(res, 'Milo Admin');
    if (post) {
      const f = await form(req), id = f.get('id'), status = f.get('status');
      const photo = f.get('photo');
      if (/^[0-9a-f-]{36}$/.test(id) && ['approved', 'rejected'].includes(status))
        await db('?id=eq.' + id, 'PATCH', { status, online: false });
      if (/^[0-9a-f-]{36}$/.test(id) && ['ok', 'remove'].includes(photo))
        await db('?id=eq.' + id, 'PATCH', photo === 'ok' ? { photo_ok: true } : { photo: null, photo_ok: false });
      return go(res, p);
    }
    const list = await db('?select=id,username,name,contact,status,online,photo,photo_ok&order=created_at.desc&limit=200');
    const count = s => list.filter(x => x.status === s).length;
    const rank = x => x.status === 'pending' ? 0 : x.photo && !x.photo_ok ? 1 : 2;
    const cards = [...list].sort((a, b) => rank(a) - rank(b)).map(c => `<div class="card"><span class="badge ${esc(c.status)}">${esc(c.status)}</span><h2>${esc(c.name)}</h2><small>@${esc(c.username)}<br>${esc(c.contact)}</small>
<form method="post"><input type="hidden" name="id" value="${c.id}">${c.photo ? `<img src="${esc(c.photo)}" alt="photo">${c.photo_ok ? '<small>Photo approved</small><br>' : '<button name="photo" value="ok">Photo approve</button> '}<button class="alt" name="photo" value="remove">Photo hatao</button><br>` : ''}<button name="status" value="approved">Approve</button> <button class="alt" name="status" value="rejected">Reject</button></form></div>`).join('');
    return page(res, '<h1>Creators</h1>' + stats([['Total', list.length], ['Pending', count('pending')], ['Approved', count('approved')], ['Photo pending', list.filter(x => x.photo && !x.photo_ok).length]]) + `<div class="grid">${cards || 'Koi application nahi'}</div>`, 200, 'admin', p);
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

  const img = p.match(/^\/creator\/photo\/([0-9a-f-]{36})$/);
  if (img) {
    const [c] = await db(`?id=eq.${img[1]}&status=eq.approved&photo_ok=is.true&select=photo`);
    if (!c?.photo) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'image/jpeg', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300' });
    return res.end(Buffer.from(c.photo.split(',')[1], 'base64'));
  }

  if (p === '/creator/me' || (p === '/creator/photo' && post)) {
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
    if (p === '/creator/photo') {
      const photo = (await form(req, 200000)).get('photo') || '';
      if (!/^data:image\/jpeg;base64,\/9j\/[A-Za-z0-9+\/]+={0,2}$/.test(photo)) return page(res, 'Photo sahi nahi', 400);
      await db('?id=eq.' + c.id, 'PATCH', { photo, photo_ok: false });
      return page(res, 'Photo mil gayi');
    }
          const [w] = await api('creator_wallets?creator_id=eq.' + c.id + '&select=available_coins,withdrawable_coins');
    return page(res, `<h1>Namaste ${esc(c.name)}</h1>${stats([['Total kamai (coins)', w?.available_coins || 0], ['Withdraw ho sakte hain', w?.withdrawable_coins || 0], ['Account', 'Approved'], ['Photo', c.photo ? (c.photo_ok ? 'Approved' : 'Pending') : 'Nahi hai']])}
<div class="grid"><div class="card"><h2>Live jao</h2><p><small>Camera chalu karke calls lo.</small></p><a class="btn" href="/#live=${token(c.id)}">Live jao</a></div>
<div class="card"><h2>Aapki photo</h2>${c.photo ? `<img src="${esc(c.photo)}" alt="Aapki photo">` : ''}<p><small>Sirf apni khud ki, kapdon wali photo lagayein.</small></p><input type="file" id="f" accept="image/*"><p id="s"></p></div></div>
<script>
const f = document.getElementById('f'), s = document.getElementById('s');
f.onchange = async () => {
  try {
    const img = await createImageBitmap(f.files[0]), n = Math.min(img.width, img.height), cv = document.createElement('canvas');
    cv.width = cv.height = 400;
    cv.getContext('2d').drawImage(img, (img.width - n) / 2, (img.height - n) / 2, n, n, 0, 0, 400, 400);
    s.textContent = 'Upload ho rahi hai...';
    const r = await fetch('/creator/photo', { method: 'POST', body: new URLSearchParams({ photo: cv.toDataURL('image/jpeg', 0.8) }) });
    s.textContent = r.ok ? 'Photo mil gayi. Admin approve karega.' : 'Upload nahi hui';
  } catch { s.textContent = 'Ye photo nahi khul payi'; }
};
</script>`, 200, 'creator', '/creator/me');
  }    ['Total kamai (coins)', w?.available_coins || 0], ['Withdraw ho sakte hain', w?.withdrawable_coins || 0]
<div class="grid"><div class="card"><h2>Live jao</h2><p><small>Camera chalu karke calls lo.</small></p><a class="btn" href="/#live=${token(c.id)}">Live jao</a></div>
<div class="card"><h2>Aapki photo</h2>${c.photo ? `<img src="${esc(c.photo)}" alt="Aapki photo">` : ''}<p><small>Sirf apni khud ki, kapdon wali photo lagayein.</small></p><input type="file" id="f" accept="image/*"><p id="s"></p></div></div>
<script>
const f = document.getElementById('f'), s = document.getElementById('s');
f.onchange = async () => {
  try {
    const img = await createImageBitmap(f.files[0]), n = Math.min(img.width, img.height), cv = document.createElement('canvas');
    cv.width = cv.height = 400;
    cv.getContext('2d').drawImage(img, (img.width - n) / 2, (img.height - n) / 2, n, n, 0, 0, 400, 400);
    s.textContent = 'Upload ho rahi hai...';
    const r = await fetch('/creator/photo', { method: 'POST', body: new URLSearchParams({ photo: cv.toDataURL('image/jpeg', 0.8) }) });
    s.textContent = r.ok ? 'Photo mil gayi. Admin approve karega.' : 'Upload nahi hui';
  } catch { s.textContent = 'Ye photo nahi khul payi'; }
};
</script>`, 200, 'creator', '/creator/me');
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
