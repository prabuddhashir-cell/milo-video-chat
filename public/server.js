// Milo Neon: random video call server + user authentication

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const creators = require('./creators');
const policies = require('./policies');
const buy = require('./buy');
const payouts = require('./payouts');
const makeCalls = require('./calls');
const { shell, stats, adminCheck } = require('./dash');

const FREE_MS = 60000;
const users = new Map();
const blocked = new Set();
let waiting = [];

const ADMIN = process.env.ADMIN_KEY;
const SITE = 'https://milo-video-chat.onrender.com';

const authSessions = new Map();
const loginFails = new Map();

const banned = new Set();

// ---------------- USER PASSWORD ----------------

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function validPassword(password, stored) {
  try {
    const [salt, hash] = stored.split(':');

    const actual = Buffer.from(hashPassword(password, salt), 'hex');
    const expected = Buffer.from(hash, 'hex');

    return actual.length === expected.length &&
      crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// ---------------- USER SESSION ----------------

// Signed, stateless session cookies survive Render restarts/deploys.
// SUPABASE_KEY is already required by this server; SESSION_SECRET can be
// configured separately in Render for independent key rotation.
const SESSION_SECRET = process.env.SESSION_SECRET || process.env.SUPABASE_KEY || process.env.ADMIN_KEY || '';

function getSession(req) {
  const cookies = String(req.headers.cookie || '');
  const match = cookies.match(/(?:^|;\s*)milo_session=([^;]+)/);
  if (!match || !SESSION_SECRET) return null;

  const parts = match[1].split('.');
  if (parts.length !== 2) return null;
  const [payload, signature] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.id || !data.username || !Number.isFinite(data.exp) || data.exp < Date.now()) return null;
    return { id: data.id, username: data.username, expires: data.exp };
  } catch {
    return null;
  }
}

function createSession(res, user) {
  if (!SESSION_SECRET) throw new Error('SESSION_SECRET or SUPABASE_KEY is required');
  const data = {
    id: user.id,
    username: user.username,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  };
  const payload = Buffer.from(JSON.stringify(data)).toString('base64url');
  const signature = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const token = payload + '.' + signature;
  res.setHeader(
    'Set-Cookie',
    `milo_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
  );
}

// ---------------- WALLET ----------------

async function walletRoute(req, res) {
  const json = (status, data) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(data));
  };
  const session = getSession(req);
  if (!session) return json(401, { error: 'Login karo' });
  try {
    const uid = 'user:' + session.id;
    const coins = await makeCalls.db('rpc/wallet', { p_uid: uid });
    const q = 'ledger?uid=eq.' + encodeURIComponent(uid) + '&select=*&limit=20';
    const rows = await makeCalls.db(q + '&order=created_at.desc').catch(() => makeCalls.db(q));
    json(200, {
      username: session.username,
      coins,
      history: rows.map(r => ({ coins: r.coins, time: r.created_at || null }))
    });
  } catch (e) {
    console.error('Wallet error:', e.message);
    json(500, { error: 'Wallet load nahi hua' });
  }
}

// ---------------- AUTH API ----------------

async function authRoute(req, res, url) {
  const json = (status, data) => {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    });

    res.end(JSON.stringify(data));
  };

  if (url.pathname === '/auth/me' && req.method === 'GET') {
    const session = getSession(req);

    return json(200, session
      ? { loggedIn: true, username: session.username }
      : { loggedIn: false });
  }

  if (url.pathname === '/auth/logout' && req.method === 'POST') {
    const match = String(req.headers.cookie || '')
      .match(/(?:^|;\s*)milo_session=([^;]+)/);

    if (match) authSessions.delete(match[1]);

    res.setHeader(
      'Set-Cookie',
      'milo_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'
    );

    return json(200, { success: true });
  }

  if (!['/auth/signup', '/auth/login'].includes(url.pathname)) {
    return json(404, { error: 'Auth route not found' });
  }

  if (req.method !== 'POST') {
    return json(405, { error: 'Method not allowed' });
  }

  try {
    let raw = '';

    for await (const chunk of req) {
      raw += chunk;

      if (raw.length > 5000) {
        return json(413, { error: 'Request too large' });
      }
    }

    const data = JSON.parse(raw);

    const username = String(data.username || '').trim();
    const password = String(data.password || '');

    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return json(400, {
        error: 'Username 3-20 characters ka hona chahiye.'
      });
    }

    if (password.length < 8 || password.length > 128) {
      return json(400, {
        error: 'Password 8-128 characters ka hona chahiye.'
      });
    }

    const base = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
    const key = process.env.SUPABASE_KEY;

    if (!base || !key) {
      return json(500, {
        error: 'Database configuration missing'
      });
    }

    const headers = {
      apikey: key,
      'Content-Type': 'application/json'
    };

    if (key.startsWith('eyJ')) {
      headers.Authorization = 'Bearer ' + key;
    }

    const lookup = await fetch(
      `${base}/rest/v1/milo_users?username=ilike.${encodeURIComponent(username.replace(/_/g, '\\_'))}&select=id,username,password_hash&limit=1`,
      { headers }
    );

    if (!lookup.ok) {
      console.error('User lookup error:', await lookup.text());
      return json(500, { error: 'Database lookup failed' });
    }

    const found = await lookup.json();

    // SIGNUP
    if (url.pathname === '/auth/signup') {
      if (found.length) {
        return json(409, {
          error: 'Ye username pehle se registered hai.'
        });
      }

      const salt = crypto.randomBytes(16).toString('hex');

      const password_hash =
        salt + ':' + hashPassword(password, salt);

      const created = await fetch(`${base}/rest/v1/milo_users`, {
        method: 'POST',
        headers: {
          ...headers,
          Prefer: 'return=representation'
        },
        body: JSON.stringify({
          username,
          password_hash
        })
      });

      if (!created.ok) {
        console.error('Signup database error:', await created.text());

        return json(400, {
          error: 'Account create nahi hua. Dobara try karo.'
        });
      }

      const rows = await created.json();

      if (!rows.length) {
        return json(500, {
          error: 'Account create nahi hua.'
        });
      }

      createSession(res, rows[0]);

      return json(201, {
        success: true,
        username: rows[0].username
      });
    }

    // LOGIN
    const user = found[0];

    const who = username.toLowerCase();
    const f = loginFails.get(who);

    if (f && f.n >= 10 && Date.now() < f.until) {
      return json(429, { error: '15 minute baad try karo.' });
    }

    if (!user || !validPassword(password, user.password_hash)) {
      loginFails.set(who, { n: f && Date.now() < f.until ? f.n + 1 : 1, until: Date.now() + 900000 });
      return json(401, {
        error: 'Username ya password galat hai.'
      });
    }

    loginFails.delete(who);
    createSession(res, user);

    return json(200, {
      success: true,
      username: user.username
    });

  } catch (error) {
    console.error('Auth error:', error.message);

    return json(500, {
      error: 'Server error. Dobara try karo.'
    });
  }
}

// ---------------- COMMON FUNCTIONS ----------------

const esc = t => String(t).replace(/[&<>"']/g, c =>
  '&#' + c.charCodeAt(0) + ';'
);

function login(req) {
  const t = Buffer.from(
    String(req.headers.authorization || '').split(' ')[1] || '',
    'base64'
  ).toString();

  const i = t.indexOf(':');

  return {
    name: t.slice(0, i).trim().slice(0, 30),
    pass: t.slice(i + 1)
  };
}

function ask(res, realm) {
  res.writeHead(401, {
    'WWW-Authenticate': `Basic realm="${realm}", charset="UTF-8"`,
    'Content-Type': 'text/plain; charset=utf-8'
  });

  res.end('Login zaroori hai');
}

async function admin(req, res, url) {
  if (!ADMIN) { res.writeHead(404); return res.end('ADMIN_KEY set nahi hai'); }
  const a = adminCheck(req, login(req).pass, ADMIN);
  if (a === 'locked') { res.writeHead(429); return res.end('15 minute baad try karo'); }
  if (a !== 'ok') return ask(res, 'Milo Admin');

  if (req.method === 'POST') {
    if (req.headers['sec-fetch-site'] !== 'same-origin') { res.writeHead(403); return res.end(); }
    const uid = String(url.searchParams.get('uid') || '').slice(0, 80);
    if (uid && url.pathname === '/admin/ban') {
      if (!banned.has(uid)) await makeCalls.db('bans', { uid });
      banned.add(uid);
      for (const u of users.values()) if (u.uid === uid) end(u, 'ban');
    }
    if (uid && url.pathname === '/admin/unban') {
      await makeCalls.db('rpc/unban', { p_uid: uid });
      banned.delete(uid);
    }
    res.writeHead(303, { Location: '/admin' });
    return res.end();
  }

  const reports = await makeCalls.db('reports?select=*&order=created_at.desc&limit=200');
  const button = (path, uid, label) => `<form method="post" action="/admin/${path}?uid=${encodeURIComponent(uid)}"><button>${label}</button></form>`;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(
    '<meta name="viewport" content="width=device-width"><h1>Milo Admin</h1><p>Online: ' + users.size +
    ' · Bans: ' + banned.size + '</p><p><a href="/admin/coins">Coins</a> · <a href="/admin/creators">Creators</a> · <a href="/admin/payouts">Payouts</a></p>' +
    (reports.map(r => `<p>${esc(new Date(r.created_at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }))}<br>
${esc(r.by_name)} ne <b>${esc(r.target_name)}</b> ko report kiya<br><small>${esc(r.target_uid)}</small></p>` +
      (banned.has(r.target_uid) ? button('unban', r.target_uid, 'Unban') : button('ban', r.target_uid, 'Ban karo'))
    ).join('') || '<p>Koi report nahi')
  );
}

// restart ke baad bans aur blocks wapas load
makeCalls.db('bans?select=uid').then(rows => rows.forEach(r => banned.add(r.uid))).catch(e => console.error('Bans load:', e.message));
makeCalls.db('reports?select=reporter_uid,target_uid&order=created_at.desc&limit=1000')
  .then(rows => rows.forEach(r => blocked.add(key(r.reporter_uid, r.target_uid))))
  .catch(e => console.error('Blocks load:', e.message));

const send = (u, m) =>
  u && !u.res.destroyed &&
  u.res.write(`data: ${JSON.stringify(m)}\n\n`);

const key = (a, b) => [a, b].sort().join('|');

function end(u, reason) {
  waiting = waiting.filter(x => x !== u);

  const p = u.peer;

  if (!p) return;

  clearTimeout(u.timer);
  clearTimeout(p.timer);

  u.peer = p.peer = null;

  send(u, { type: 'end', reason });
  send(p, { type: 'end', reason });
}

const calls = makeCalls({
  send,
  end,
  leaveQueue: u => waiting = waiting.filter(x => x !== u)
});

// login ho to wallet account ka, warna browser ka
function walletId(req, url) {
  const device = String(url.searchParams.get('uid')).slice(0, 64).replace(/^user:/i, '');
  const session = getSession(req);
  return session && !banned.has(device) ? 'user:' + session.id : device;
}

function find(u) {
  end(u, 'next');

  if (banned.has(u.uid)) {
    return send(u, { type: 'end', reason: 'ban' });
  }

  const p = waiting.find(x =>
    x.uid !== u.uid &&
    !blocked.has(key(x.uid, u.uid))
  );

  if (!p) {
    waiting.push(u);
    return send(u, { type: 'wait' });
  }

  waiting = waiting.filter(x => x !== p);

  u.peer = p;
  p.peer = u;

  u.last = p;
  p.last = u;

  u.match = p.match = crypto.randomUUID();

  u.timer = p.timer = setTimeout(
    () => end(u, 'time'),
    FREE_MS
  );

  send(u, {
    type: 'match',
    match: u.match,
    caller: true,
    ms: FREE_MS
  });

  send(p, {
    type: 'match',
    match: u.match,
    caller: false,
    ms: FREE_MS
  });
}

// ---------------- HTTP SERVER ----------------

http.createServer((req, res) => {
  let url;

  try {
    url = new URL(req.url, 'http://x');
  } catch {
    res.writeHead(400);
    return res.end();
  }

  // AUTH ROUTES - creators se pehle
  if (url.pathname.startsWith('/auth/')) {
    return authRoute(req, res, url);
  }

  if (url.pathname === '/wallet') return walletRoute(req, res);

  if (buy(req, res, url, getSession(req))) return;
  if (payouts(req, res, url)) return;
  if (creators(req, res, url)) return;
  if (policies(req, res, url)) return;

  // GOOGLE SITEMAP
  if (url.pathname === '/sitemap.xml') {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${SITE}/</loc>
  </url>
</urlset>`;

    res.writeHead(200, {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600'
    });

    return res.end(req.method === 'HEAD' ? undefined : xml);
  }

  // ROBOTS
  if (url.pathname === '/robots.txt') {
    const robots = `User-agent: *
Allow: /
Disallow: /admin
Disallow: /events
Disallow: /msg

Sitemap: ${SITE}/sitemap.xml
`;

    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600'
    });

    return res.end(req.method === 'HEAD' ? undefined : robots);
  }

  if (url.pathname.startsWith('/admin')) {
    return admin(req, res, url).catch(e => { console.error(e.message); if (!res.headersSent) res.writeHead(500); res.end('Kuch gadbad hui'); });
  }

  if (url.pathname === '/online') {
    res.writeHead(200, {
      'Content-Type': 'text/plain'
    });

    return res.end(String(users.size));
  }

  if (url.pathname === '/creators/live') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    });

    return res.end(JSON.stringify(calls.list()));
  }

  // SERVER EVENTS
  if (url.pathname === '/events') {
    const id = crypto.randomUUID();

    const u = {
      res,
      uid: walletId(req, url),
      peer: null,
      name: ''
    };

    users.set(id, u);

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache'
    });

    send(u, { type: 'hello', id });

    const ping = setInterval(
      () => res.write(': ping\n\n'),
      20000
    );

    req.on('close', () => {
      clearInterval(ping);
      calls.leave(u);
      end(u, 'left');
      users.delete(id);
    });

    return;
  }

  // MESSAGES
  if (url.pathname === '/msg' && req.method === 'POST') {
    let body = '';

    req.on('data', d => {
      body += d;

      if (body.length > 50000) req.destroy();
    });

    req.on('end', () => {
      try {
        const m = JSON.parse(body);
        const u = users.get(m.id);

        if (!u) {
          res.writeHead(404);
          return res.end();
        }

        if (calls.msg(u, m)) {
          res.writeHead(204);
          return res.end();
        }

        if (m.type === 'find') {
          if (m.name) {
            u.name = String(m.name).trim().slice(0, 30);
          }

          find(u);
        }

        if (m.type === 'stop') {
          end(u, 'stop');
        }

        if (m.type === 'chat' && u.peer && m.match === u.match) {
          send(u.peer, {
            type: 'chat',
            match: u.match,
            text: String(m.text).slice(0, 300)
          });
        }

        if (m.type === 'signal' && u.peer && m.match === u.match) {
          send(u.peer, {
            type: 'signal',
            match: u.match,
            data: m.data
          });
        }

        const t = u.peer || u.last;

        if (m.type === 'report' && t) {
          console.log(
            'REPORT',
            new Date().toISOString(),
            u.uid,
            '->',
            t.uid
          );

          makeCalls.db('reports', { reporter_uid: u.uid, target_uid: t.uid, by_name: u.name, target_name: t.name })
            .catch(e => console.error('Report save:', e.message));

          blocked.add(key(u.uid, t.uid));

          if (u.peer) end(u, 'report');

          u.last = null;
        }

        res.writeHead(204);
        res.end();

      } catch {
        res.writeHead(400);
        res.end();
      }
    });

    return;
  }

  // HOME PAGE
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8'
  });

  fs.readFile(
    path.join(__dirname, 'public', 'index.html'),
    'utf8',
    (err, html) => {
      if (err) return res.end('index.html nahi mila');
      res.end(html);
    }
  );

}).listen(
  process.env.PORT || 3000,
  () => console.log('Milo chal raha hai')
);
