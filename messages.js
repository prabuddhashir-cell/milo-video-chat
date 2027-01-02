// Milo Neon: paid messages (user 10 coin, creator reply free)
const { db } = require('./calls');
const { shell, adminCheck } = require('./dash');
const crypto = require('crypto');

const esc = t => String(t).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const isId = s => /^[0-9a-f-]{36}$/.test(s);
const when = t => new Date(t).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
const REASONS = [['sexual', 'Nudity / sexual'], ['minor', 'Under 18'], ['fake', 'Fake / impersonation'], ['abuse', 'Gaali / dhamki'], ['other', 'Kuch aur']];

const form = req => new Promise((ok, no) => {
  let b = '';
  req.on('data', d => { b += d; if (b.length > 5000) { req.destroy(); no(new Error('bada')); } });
  req.on('end', () => ok(new URLSearchParams(b)));
});

const fails = new Map();
async function creatorLogin(req) {
  const t = Buffer.from(String(req.headers.authorization || '').split(' ')[1] || '', 'base64').toString();
  const i = t.indexOf(':'), user = t.slice(0, i).trim().toLowerCase(), pass = t.slice(i + 1);
  if (!/^[a-z0-9_]{3,20}$/.test(user)) return null;
  const f = fails.get(user);
  if (f && f.n >= 10 && Date.now() < f.until) return null;
  const [c] = await db('creators?username=eq.' + user + '&status=eq.approved&select=id,name,pass_hash');
  if (c) {
    const [salt, hash] = c.pass_hash.split(':');
    const got = crypto.scryptSync(pass, salt, 32);
    const want = Buffer.from(hash, 'hex');
    if (got.length === want.length && crypto.timingSafeEqual(got, want)) { fails.delete(user); return c; }
  }
  fails.set(user, { n: f && Date.now() < f.until ? f.n + 1 : 1, until: Date.now() + 900000 });
  return null;
}

const CSS = 'body{max-width:560px;margin:auto;padding:16px;background:#0d0919;color:#fff;font:16px/1.5 system-ui}a{color:#e7a8ff}.c{background:#17112b;border-radius:16px;padding:12px;margin:10px 0;display:flex;gap:12px;align-items:center;overflow-wrap:anywhere}.c img{width:52px;height:52px;border-radius:50%}input,select,button{font:inherit;padding:11px;border-radius:12px;border:1px solid #ffffff30;background:#21183b;color:#fff;margin:4px 0}input{width:100%;box-sizing:border-box}';
const html = (res, body, code = 200) => {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Messages - Milo Neon</title><style>${CSS}</style>${body}`);
};
const go = (res, to) => { res.writeHead(303, { Location: to }); res.end(); };
const once = 'onsubmit="this.querySelector(\'button\').disabled=true"';
const reportForm = (hidden) => `<form method="post" ${once}>${hidden}<select name="reason">${REASONS.map(([v, n]) => `<option value="${v}">${n}</option>`).join('')}</select> <button name="act" value="report">Report aur block</button></form>`;

module.exports = ({ getSession, isOnline, isBanned, isBlocked, report }) => {
  async function userPage(req, res, url) {
    const s = getSession(req);
    if (!s) return html(res, '<p>Pehle <a href="/">login karo</a>.</p>', 401);
    const uid = 'user:' + s.id;
    if (isBanned(uid)) return html(res, '<p>Aapka account band hai.</p>', 403);
    const creators = await db('creators?status=eq.approved&select=id,name,photo_ok&order=name.asc&limit=200');
    const c = creators.find(x => x.id === url.searchParams.get('c'));

    if (req.method === 'POST') {
      if (!c) return go(res, '/messages');
      const f = await form(req);
      if (f.get('act') === 'report') {
        await report(uid, 'creator:' + c.id, s.username, c.name, f.get('reason'));
        return go(res, '/messages?done=report');
      }
      if (isBlocked(uid, 'creator:' + c.id)) return go(res, '/messages?done=blocked');
      const left = await db('rpc/send_message', { p_uid: uid, p_creator: c.id, p_body: String(f.get('body') || '').slice(0, 300) });
      return go(res, '/messages?c=' + c.id + (left === -1 ? '&done=coins' : ''));
    }

    const done = { coins: 'Coin kam hain. Store se coin lo.', report: 'Report mil gayi. Ye chat block ho gayi.', blocked: 'Ye chat block hai.' }[url.searchParams.get('done')] || '';
    const coins = await db('rpc/wallet', { p_uid: uid });
    const head = `<p><a href="/">Milo Neon</a> · <a href="/messages">Creators</a> · 🪙 ${coins}</p><p>${done}</p>`;
    if (!c) {
      creators.sort((a, b) => isOnline(b.id) - isOnline(a.id));
      return html(res, head + `<h2>Creators (${creators.length})</h2>` + (creators.map(x => `<div class="c">${x.photo_ok ? `<img src="/creator/photo/${x.id}" alt="">` : ''}<div><b>${esc(x.name)}</b><br>${isOnline(x.id) ? '🟢 Online' : '⚪ Offline'}<br><a href="/messages?c=${x.id}">Message bhejo</a></div></div>`).join('') || 'Abhi koi creator nahi hai.'));
    }
    const msgs = (await db(`messages?creator_id=eq.${c.id}&user_uid=eq.${uid}&select=from_creator,body,created_at&order=id.desc&limit=50`)).reverse();
    html(res, head + `<h2>${esc(c.name)} ${isOnline(c.id) ? '🟢' : '⚪'}</h2>` +
      msgs.map(m => `<div class="c"><div><b>${m.from_creator ? esc(c.name) : 'Aap'}</b> <small>${when(m.created_at)}</small><br>${esc(m.body)}</div></div>`).join('') +
      (isBlocked(uid, 'creator:' + c.id) ? '<p>Ye chat block hai.</p>' : `<form method="post" ${once}><input name="body" maxlength="300" required placeholder="Message likho"><button>Bhejo · 10 coin</button></form><p><small>Har message ke 10 coin katte hain. Reply ki guarantee nahi hai.</small></p><p><a href="/messages?c=${c.id}">Reply check karo</a></p>${reportForm('')}`));
  }

  async function creatorPage(req, res) {
    const c = await creatorLogin(req);
    if (!c) { res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Milo Creator", charset="UTF-8"' }); return res.end('Login zaroori hai'); }
    if (req.method === 'POST') {
      const f = await form(req), uid = String(f.get('uid') || '');
      if (!/^user:[0-9a-f-]{36}$/.test(uid)) return go(res, '/creator/messages');
      const [seen] = await db(`messages?creator_id=eq.${c.id}&user_uid=eq.${uid}&select=id&limit=1`);
      if (seen && f.get('act') === 'report') await report('creator:' + c.id, uid, c.name, 'user', f.get('reason'));
      else {
        const body = String(f.get('body') || '').trim().slice(0, 300);
        if (seen && body && !isBlocked(uid, 'creator:' + c.id)) await db('messages', { creator_id: c.id, user_uid: uid, from_creator: true, body });
      }
      return go(res, '/creator/messages');
    }
    const rows = await db(`messages?creator_id=eq.${c.id}&select=user_uid,from_creator,body,created_at&order=id.desc&limit=300`);
    const chats = new Map();
    for (const m of rows) { if (!chats.has(m.user_uid)) chats.set(m.user_uid, []); chats.get(m.user_uid).unshift(m); }
    const ids = [...chats.keys()].map(u => u.slice(5)).filter(isId);
    const users = ids.length ? await db('milo_users?id=in.(' + ids.join(',') + ')&select=id,username') : [];
    const name = uid => (users.find(u => 'user:' + u.id === uid) || {}).username || 'User';
    const cards = [...chats].map(([uid, list]) => `<div class="card"><h2>${esc(name(uid))}</h2>${list.slice(-10).map(m => `<p><small>${when(m.created_at)}</small><br><b>${m.from_creator ? 'Aap' : esc(name(uid))}:</b> ${esc(m.body)}</p>`).join('')}${isBlocked(uid, 'creator:' + c.id) ? '<p>Blocked</p>' : `<form method="post" ${once}><input type="hidden" name="uid" value="${uid}"><input name="body" maxlength="300" required placeholder="Reply"><button>Reply</button></form>${reportForm(`<input type="hidden" name="uid" value="${uid}">`)}`}</div>`).join('');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(shell(`<h1>Messages</h1><p><a href="/creator/me">Dashboard</a> · <a href="/creator/messages">Refresh</a></p><div class="grid">${cards || 'Abhi koi message nahi'}</div>`, 'creator', '/creator/messages'));
  }

  return (req, res, url) => {
    const p = url.pathname;
    if (p !== '/messages' && p !== '/creator/messages') return false;
    const fail = e => { console.error('Messages:', e.message); if (!res.headersSent) res.writeHead(500); res.end('Kuch gadbad hui'); };
    if (req.method === 'POST' && req.headers['sec-fetch-site'] !== 'same-origin') { res.writeHead(403); res.end(); return true; }
    (p === '/messages' ? userPage(req, res, url) : creatorPage(req, res)).catch(fail);
    return true;
  };
};
