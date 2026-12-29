// Milo: random video call ka test server (koi extra library nahi)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const FREE_MS = 120000, users = new Map(), blocked = new Set();
let waiting = [];
// Render ke Environment mein set karo. Code yahan mat likhna.
const INVITE = process.env.INVITE_CODE, ADMIN = process.env.ADMIN_KEY;
const reports = [], banned = new Set();
const SECRET = process.env.SESSION_SECRET;
const FB_KEY = process.env.FIREBASE_API_KEY, FB_DOMAIN = process.env.FIREBASE_AUTH_DOMAIN;
const sign = d => crypto.createHmac('sha256', SECRET).update(d).digest('base64url');
function session(req) {
  const c = /(?:^|; )milo=([\w-]+)\.([\w-]+)/.exec(req.headers.cookie || '');
  if (!SECRET || !c || sign(c[1]) !== c[2]) return null;
  const s = JSON.parse(Buffer.from(c[1], 'base64url'));
  return s.exp > Date.now() ? s : null;
}
const loginPage = () => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Milo sign in</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{font-family:system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#14102e}
main{width:100%;max-width:360px;color:#fff}
h1{color:#ffc53d;font-size:3rem;margin:0;letter-spacing:-.04em}label{display:block;margin:16px 0}
input:not([type=checkbox]){display:block;width:100%;margin-top:6px;padding:12px;font-size:16px;border:1px solid GrayText;border-radius:10px}
button{width:100%;padding:12px;font-size:16px;font-weight:600;border:0;border-radius:99px;background:#ffc53d;color:#14102e;cursor:pointer}
button:disabled{opacity:.5}#msg{min-height:1.4em;margin-bottom:0;font-weight:600}
</style>
<main><p style="margin:0">Random video call</p>
<h1>Milo</h1><p>Aage badhne ke liye mobile number verify karein.</p><label><input type="checkbox" id="age"> Main 18 saal ya usse bada hoon</label>
${INVITE ? '<label>Invite code<input id="code"></label>' : ''}
<label>Mobile number<input id="phone" inputmode="numeric" maxlength="10" placeholder="10 digit"></label>
<button id="get">OTP bhejo</button><div id="cap"></div><div id="step2" hidden><label>OTP<input id="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label><button id="check">Verify karo</button></div>
<script src="https://www.gstatic.com/firebasejs/10.12.2/firebase-app-compat.js"></script>
<script src="https://www.gstatic.com/firebasejs/10.12.2/firebase-auth-compat.js"></script>
<script>
firebase.initializeApp(${JSON.stringify({ apiKey: FB_KEY, authDomain: FB_DOMAIN })});
const $ = id => document.getElementById(id), say = t => $('msg').textContent = t;
let sent, cap;
$('get').onclick = async () => {
  const n = $('phone').value.trim();
  if (!$('age').checked) return say('18+ wala box tick karein');
  if (!/^[6-9][0-9]{9}$/.test(n)) return say('Sahi 10 digit number daalein');
  $('get').disabled = true;
  try {
    cap = cap || new firebase.auth.RecaptchaVerifier('cap', { size: 'invisible' });
    sent = await firebase.auth().signInWithPhoneNumber('+91' + n, cap); say('OTP bhej diya'); $('step2').hidden = false; $('otp').focus();
  } catch (e) { say('OTP nahi gaya: ' + e.code); }
  setTimeout(() => $('get').disabled = false, 30000);
};
$('check').onclick = async () => {
  if (!sent) return say('Pehle OTP mangwayein');
  try {
    const c = await sent.confirm($('otp').value.trim());
    done({ phone: await c.user.getIdToken() });
  } catch (e) { say('OTP galat hai'); }
};
</script>
<p id="msg" role="alert"></p></main>
<script>async function done(g) {
  const r = await fetch('/auth', { method: 'POST', body: JSON.stringify({ phone: g.phone, name: g.name,
    adult: document.getElementById('age').checked, code: (document.getElementById('code') || {}).value }) });
  if (r.ok) location.href = '/'; else document.getElementById('msg').textContent = await r.text();
}</script>`;
function auth(req, res) {
  let body = '';
  const fail = t => { res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(t); };
  req.on('data', d => { body += d; if (body.length > 10000) req.destroy(); });
  req.on('end', async () => {
    try {
      const m = JSON.parse(body);
      if (m.adult !== true) return fail('18+ wala box tick karein');
      if (INVITE && String(m.code).trim() !== INVITE) return fail('Invite code galat hai');
      const x = await (await fetch('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + FB_KEY,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken: m.phone }) })).json();
      const p = x.users && x.users[0];
      if (!p || !p.phoneNumber) return fail('OTP sign-in fail hua');
      const uid = 'p:' + p.localId, name = String(m.name || '').trim() || 'User';
      if (banned.has(uid)) return fail('Aap banned hain');
      const d = Buffer.from(JSON.stringify({ uid, name: String(name).slice(0, 30), exp: Date.now() + 365 * 864e5 })).toString('base64url');
      res.writeHead(204, { 'Set-Cookie': `milo=${d}.${sign(d)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000` });
      res.end();
    } catch { fail('Sign-in nahi ho paya, dobara try karein'); }
  });
}
const esc = t => String(t).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
function login(req) {
  const t = Buffer.from(String(req.headers.authorization || '').split(' ')[1] || '', 'base64').toString();
  const i = t.indexOf(':');
  return { name: t.slice(0, i).trim().slice(0, 30), pass: t.slice(i + 1) };
}
function ask(res, realm) {
  res.writeHead(401, { 'WWW-Authenticate': `Basic realm="${realm}", charset="UTF-8"`, 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Login zaroori hai');
}
function admin(req, res, url) {
  if (!ADMIN) { res.writeHead(404); return res.end('ADMIN_KEY set nahi hai'); }
  if (login(req).pass !== ADMIN) return ask(res, 'Milo Admin');
  if (req.method === 'POST') {
    if (req.headers['sec-fetch-site'] !== 'same-origin') { res.writeHead(403); return res.end(); }
    const r = reports.find(x => x.id === url.searchParams.get('id'));
    if (r) {
      banned.add(r.uid);
      for (const u of users.values()) if (u.uid === r.uid) end(u, 'ban');
    }
    res.writeHead(303, { Location: '/admin' }); return res.end();
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<meta name="viewport" content="width=device-width"><h1>Milo Admin</h1><p>Online: ' + users.size + '</p>' +
    (reports.map(r => `<p>${esc(r.time)}<br>${esc(r.by)} ne <b>${esc(r.name)}</b> ko report kiya
    ${banned.has(r.uid) ? '(banned)' : `<form method="post" action="/admin/ban?id=${r.id}"><button>Ban karo</button></form>`}`).join('') || '<p>Koi report nahi'));
}
const send = (u, m) => u && u.res.write(`data: ${JSON.stringify(m)}\n\n`);
const key = (a, b) => [a, b].sort().join('|');

function end(u, reason) {
  waiting = waiting.filter(x => x !== u);
  const p = u.peer;
  if (!p) return;
  clearTimeout(u.timer);
  u.peer = p.peer = null;
  send(u, { type: 'end', reason });
  send(p, { type: 'end', reason });
}

function find(u) {
  end(u, 'next');
  if (banned.has(u.uid)) return send(u, { type: 'end', reason: 'ban' });
  const p = waiting.find(x => x.uid !== u.uid && !blocked.has(key(x.uid, u.uid)));
  if (!p) { waiting.push(u); return send(u, { type: 'wait' }); }
  waiting = waiting.filter(x => x !== p);
  u.peer = p; p.peer = u;
  u.last = p; p.last = u;
  u.match = p.match = crypto.randomUUID();
  u.timer = p.timer = setTimeout(() => end(u, 'time'), FREE_MS);
  send(u, { type: 'match', match: u.match, caller: true, ms: FREE_MS });
  send(p, { type: 'match', match: u.match, caller: false, ms: FREE_MS });
}

http.createServer((req, res) => {
  let url;
  try { url = new URL(req.url, 'http://x'); }
  catch { res.writeHead(400); return res.end(); }
  if (url.pathname.startsWith('/admin')) return admin(req, res, url);
  if (!FB_KEY || !FB_DOMAIN || !SECRET) { res.writeHead(503); return res.end('FIREBASE_API_KEY, FIREBASE_AUTH_DOMAIN aur SESSION_SECRET set karo'); }
  if (url.pathname === '/auth' && req.method === 'POST') return auth(req, res);
  if (url.pathname === '/logout') {
    res.writeHead(303, { Location: '/', 'Set-Cookie': 'milo=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });
    return res.end();
  }
  const who = session(req);
  if (!who || banned.has(who.uid)) {
    if (url.pathname !== '/') { res.writeHead(401); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(loginPage());
  }
  if (url.pathname === '/events') {
    const id = crypto.randomUUID();
    const u = { res, uid: who.uid, peer: null, name: who.name };
    users.set(id, u);
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    send(u, { type: 'hello', id });
    const ping = setInterval(() => res.write(': ping\n\n'), 20000);
    req.on('close', () => { clearInterval(ping); end(u, 'left'); users.delete(id); });
    return;
  }
  if (url.pathname === '/msg' && req.method === 'POST') {
    let body = '';
    req.on('data', d => { body += d; if (body.length > 50000) req.destroy(); });
    req.on('end', () => {
      try {
        const m = JSON.parse(body), u = users.get(m.id);
        if (!u || u.uid !== who.uid) { res.writeHead(404); return res.end(); }
        if (m.type === 'find') find(u);
        if (m.type === 'stop') end(u, 'stop');
        if (m.type === 'chat' && u.peer && m.match === u.match) send(u.peer, { type: 'chat', match: u.match, text: String(m.text).slice(0, 300) });
        if (m.type === 'signal' && u.peer && m.match === u.match) send(u.peer, { type: 'signal', match: u.match, data: m.data });
        const t = u.peer || u.last;
        if (m.type === 'report' && t) {
          console.log('REPORT', new Date().toISOString(), u.uid, '->', t.uid);
          reports.push({ id: crypto.randomUUID(), time: new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }), by: u.name, name: t.name, uid: t.uid });
          if (reports.length > 200) reports.shift();
          blocked.add(key(u.uid, t.uid));
          if (u.peer) end(u, 'report');
          u.last = null;
        }
        res.writeHead(204); res.end();
      } catch { res.writeHead(400); res.end(); }
    });
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  fs.readFile(path.join(__dirname, 'public', 'index.html'), 'utf8', (err, html) => {
    if (err) return res.end('index.html nahi mila');
    res.end(html + '<a href="/logout" style="position:fixed;top:12px;right:12px;z-index:9999;padding:8px 16px;border-radius:99px;background:#ffc53d;color:#14102e;font:600 14px system-ui;text-decoration:none">Logout</a>');
  });
}).listen(process.env.PORT || 3000, () => console.log('Milo chal raha hai'));
