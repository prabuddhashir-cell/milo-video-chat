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
const otpResendAt = new Map();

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

// ---------------- EMAIL RECOVERY ----------------
function tokenHash(token) { return crypto.createHash('sha256').update(token).digest('hex'); }
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254; }
async function sendAccountEmail(to, subject, html) {
  const apiKey = process.env.BREVO_API_KEY;
  const from = process.env.MAIL_FROM;
  if (!apiKey || !from) throw new Error('BREVO_API_KEY and MAIL_FROM are required');
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': apiKey, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ sender: { email: from }, to: [{ email: to }], subject, htmlContent: html })
  });
  if (!r.ok) {
    const detail = await r.text();
    console.error('Brevo email provider error:', detail);
    throw new Error('Email delivery failed');
  }
}
async function readJson(req) {
  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 5000) throw new Error('Request too large'); }
  return JSON.parse(raw || '{}');
}
async function userDb(base, key, query, options={}) {
  const headers = { apikey:key, 'Content-Type':'application/json', ...options.headers };
  if (key.startsWith('eyJ')) headers.Authorization = 'Bearer ' + key;
  return fetch(base + '/rest/v1/' + query, { ...options, headers });
}

// ---------------- IT RULES ----------------

// report reason: [label, action deadline in hours]
const REASONS = { sexual: ['Nudity / sexual', 2], minor: ['Under 18', 2], fake: ['Fake / morphed', 2], abuse: ['Gaali / dhamki', 36], other: ['Other', 168] };

const ALERT_TO = process.env.ALERT_EMAIL || 'Miloneon.partners@gmail.com';
const alerted = new Map();

// same user + same reason: 10 minute mein ek hi email (Brevo limit bachane ke liye)
function reportAlert(targetUid, targetName, reason) {
  const [label, hours] = REASONS[reason];
  const k = targetUid + '|' + reason;
  if (Date.now() - (alerted.get(k) || 0) < 600000) return;
  alerted.set(k, Date.now());
  sendAccountEmail(ALERT_TO, `Milo Neon report: ${label} (${hours} ghante)`,
    `<p><b>${esc(label)}</b></p><p>Reported: ${esc(targetName || 'naam nahi')}</p><p>${hours} ghante ke andar action lo.</p><p><a href="${SITE}/admin">Admin kholo</a></p>`)
    .catch(e => { alerted.delete(k); console.error('Report alert:', e.message); });
}

function sdb(query, options) {
  return userDb((process.env.SUPABASE_URL || '').replace(/\/$/, ''), process.env.SUPABASE_KEY, query, options);
}

async function deleteRequest(req, res) {
  const json = (status, data) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(data)); };
  const session = getSession(req);
  if (req.method !== 'POST' || req.headers['sec-fetch-site'] !== 'same-origin') return json(403, { error: 'Not allowed' });
  if (!session) return json(401, { error: 'Login karo' });
  try {
    const r = await sdb('delete_requests?on_conflict=user_id', { method: 'POST', headers: { Prefer: 'resolution=ignore-duplicates,return=minimal' }, body: JSON.stringify({ user_id: String(session.id), username: session.username }) });
    if (!r.ok) throw new Error(await r.text());
    json(200, { message: 'Request mil gayi. Kanoon ke hisab se kuch records 180 din tak rakhe jayenge.' });
  } catch (e) {
    console.error('Delete request:', e.message);
    json(500, { error: 'Request save nahi hui' });
  }
}

// ---------------- AUTH API ----------------

async function authRoute(req, res, url) {
  const json = (status, data) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(data));
  };

  if (url.pathname === '/auth/me' && req.method === 'GET') {
    const session = getSession(req);
    return json(200, session ? { loggedIn: true, username: session.username } : { loggedIn: false });
  }

  if (url.pathname === '/auth/logout' && req.method === 'POST') {
    res.setHeader('Set-Cookie', 'milo_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');
    return json(200, { success: true });
  }

  const allowed = ['/auth/signup','/auth/login','/auth/verify','/auth/resend','/auth/forgot','/auth/reset','/auth/email/start','/auth/email/confirm'];
  if (!allowed.includes(url.pathname)) return json(404, { error: 'Auth route not found' });
  if (req.method !== 'POST') return json(405, { error: 'Method not allowed' });

  try {
    const data = await readJson(req);
    const base = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
    const key = process.env.SUPABASE_KEY;
    if (!base || !key) return json(500, { error: 'Database configuration missing' });

    const otpHash = code => crypto.createHmac('sha256', SESSION_SECRET || key).update(String(code)).digest('hex');

    // New signup verification: six-digit OTP. Accept old verification links during migration.
    if (url.pathname === '/auth/verify' && data.token && !data.code) {
      const token = String(data.token || '');
      if (!/^[a-f0-9]{64}$/.test(token)) return json(400,{error:'Verification link invalid hai.'});
      const old = await userDb(base,key,'milo_users?email_verify_hash=eq.'+tokenHash(token)+'&select=id,email_verify_expires&limit=1');
      const oldUser = old.ok ? (await old.json())[0] : null;
      if (!oldUser || !oldUser.email_verify_expires || Date.parse(oldUser.email_verify_expires)<Date.now()) return json(400,{error:'Link expire ya invalid hai.'});
      const oldUpdate = await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(oldUser.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email_verified:true,email_verify_hash:null,email_verify_expires:null,email_verify_attempts:0})});
      if (!oldUpdate.ok) return json(500,{error:'Email verify nahi ho paya.'});
      return json(200,{success:true,message:'Email verify ho gaya. Ab login karein.'});
    }
    if (url.pathname === '/auth/verify') {
      const email = String(data.email || '').trim().toLowerCase();
      const code = String(data.code || '').trim();
      if (!validEmail(email) || !/^\d{6}$/.test(code)) return json(400, { error: 'Email aur 6-digit OTP sahi daalo.' });
      const r = await userDb(base,key,'milo_users?email=eq.'+encodeURIComponent(email)+'&select=id,username,email,email_verified,email_verify_hash,email_verify_expires,email_verify_attempts&limit=1');
      if (!r.ok) return json(500,{error:'Verification check nahi ho paya.'});
      const u = (await r.json())[0];
      if (!u || u.email_verified) return json(400,{error:'OTP invalid ya account pehle se verify hai.'});
      const attempts = Number(u.email_verify_attempts || 0);
      if (attempts >= 5) return json(429,{error:'OTP attempts khatam. Naya OTP bhejein.'});
      if (!u.email_verify_expires || Date.parse(u.email_verify_expires) < Date.now()) return json(400,{error:'OTP expire ho gaya. Naya OTP bhejein.'});
      const expected = String(u.email_verify_hash || '');
      const actual = otpHash(code);
      const a = Buffer.from(expected); const b = Buffer.from(actual);
      if (a.length !== b.length || !crypto.timingSafeEqual(a,b)) {
        await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email_verify_attempts:attempts+1})});
        return json(400,{error:'OTP galat hai. Dobara check karo.'});
      }
      const upd = await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email_verified:true,email_verify_hash:null,email_verify_expires:null,email_verify_attempts:0})});
      if (!upd.ok) return json(500,{error:'Email verify nahi ho paya.'});
      return json(200,{success:true,message:'Email verify ho gaya. Ab email aur password se login karein.'});
    }

    if (url.pathname === '/auth/resend') {
      const email = String(data.email || '').trim().toLowerCase();
      if (!validEmail(email)) return json(400,{error:'Valid email address daalo.'});
      const last = otpResendAt.get(email) || 0;
      if (Date.now() - last < 60000) return json(429,{error:'Naya OTP bhejne se pehle 1 minute rukna hoga.'});
      const r = await userDb(base,key,'milo_users?email=eq.'+encodeURIComponent(email)+'&email_verified=eq.false&select=id,username,email&limit=1');
      if (!r.ok) return json(500,{error:'Account check nahi ho paya.'});
      const u = (await r.json())[0];
      if (!u) return json(200,{success:true,message:'Agar unverified account mila, naya OTP bhej diya gaya hai.'});
      const code = String(crypto.randomInt(100000,1000000));
      const exp = new Date(Date.now()+15*60*1000).toISOString();
      const upd = await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email_verify_hash:otpHash(code),email_verify_expires:exp,email_verify_attempts:0})});
      if (!upd.ok) return json(500,{error:'Naya OTP save nahi hua.'});
      await sendAccountEmail(email,'Your Milo Neon verification code',`<p>Namaste ${esc(u.username)},</p><p>Aapka Milo Neon verification OTP:</p><h1 style="letter-spacing:6px">${code}</h1><p>Ye OTP 15 minute tak valid hai. Ise kisi ke saath share na karein.</p>`);
      otpResendAt.set(email,Date.now());
      return json(200,{success:true,message:'Naya OTP email kar diya hai.'});
    }


    if (url.pathname === '/auth/forgot') {
      const email = String(data.email || '').trim().toLowerCase();
      if (!validEmail(email)) return json(400,{error:'Valid email address daalo.'});
      const r = await userDb(base,key,'milo_users?email=eq.'+encodeURIComponent(email)+'&email_verified=eq.true&select=id,username,email&limit=1');
      if (r.ok) {
        const u = (await r.json())[0];
        if (u) {
          const token = crypto.randomBytes(32).toString('hex');
          const exp = new Date(Date.now()+60*60*1000).toISOString();
          const upd = await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({password_reset_hash:tokenHash(token),password_reset_expires:exp})});
          if (upd.ok) await sendAccountEmail(email,'Milo Neon password reset',`<p>Namaste ${esc(u.username)},</p><p>Password reset link 1 ghante tak valid hai.</p><p><a href="${SITE}/?reset=${token}">Reset password</a></p><p>Agar aapne request nahi ki, email ignore karein.</p>`);
        }
      }
      return json(200,{success:true,message:'Agar verified account mila, reset link email kar diya gaya hai.'});
    }

    if (url.pathname === '/auth/reset') {
      const token=String(data.token||''), password=String(data.password||'');
      if (!/^[a-f0-9]{64}$/.test(token)) return json(400,{error:'Reset link invalid hai.'});
      if (password.length<8 || password.length>128) return json(400,{error:'Password 8-128 characters ka hona chahiye.'});
      const r=await userDb(base,key,'milo_users?password_reset_hash=eq.'+tokenHash(token)+'&select=id,password_reset_expires&limit=1');
      const u=r.ok?(await r.json())[0]:null;
      if(!u || !u.password_reset_expires || Date.parse(u.password_reset_expires)<Date.now()) return json(400,{error:'Reset link expire ya invalid hai.'});
      const salt=crypto.randomBytes(16).toString('hex');
      const upd=await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({password_hash:salt+':'+hashPassword(password,salt),password_reset_hash:null,password_reset_expires:null})});
      if(!upd.ok) return json(500,{error:'Password update nahi hua.'});
      return json(200,{success:true,message:'Password update ho gaya. Ab login karein.'});
    }

    if (url.pathname === '/auth/email/start') {
      const session=getSession(req); if(!session) return json(401,{error:'Pehle login karo.'});
      const email=String(data.email||'').trim().toLowerCase();
      if(!validEmail(email)) return json(400,{error:'Valid email address daalo.'});
      const dup=await userDb(base,key,'milo_users?email=eq.'+encodeURIComponent(email)+'&select=id&limit=1');
      if(!dup.ok) return json(500,{error:'Email check nahi ho paya.'});
      if((await dup.json()).some(x=>String(x.id)!==String(session.id))) return json(409,{error:'Ye email doosre account se linked hai.'});
      const token=crypto.randomBytes(32).toString('hex'), exp=new Date(Date.now()+24*60*60*1000).toISOString();
      const upd=await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(session.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email,email_verified:false,email_verify_hash:tokenHash(token),email_verify_expires:exp,email_verify_attempts:0})});
      if(!upd.ok) return json(500,{error:'Email save nahi hua.'});
      await sendAccountEmail(email,'Verify your Milo Neon recovery email',`<p>Recovery email verify karne ke liye <a href="${SITE}/?recovery=${token}">yahan click karein</a>. Link 24 ghante valid hai.</p>`);
      return json(200,{success:true,message:'Verification link email kar diya hai.'});
    }

    if (url.pathname === '/auth/email/confirm') {
      const token=String(data.token||'');
      if(!/^[a-f0-9]{64}$/.test(token)) return json(400,{error:'Verification link invalid hai.'});
      const r=await userDb(base,key,'milo_users?email_verify_hash=eq.'+tokenHash(token)+'&select=id,email,email_verify_expires&limit=1');
      const u=r.ok?(await r.json())[0]:null;
      if(!u || !u.email_verify_expires || Date.parse(u.email_verify_expires)<Date.now()) return json(400,{error:'Verification link expire ya invalid hai.'});
      const upd=await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(u.id),{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({email_verified:true,email_verify_hash:null,email_verify_expires:null,email_verify_attempts:0})});
      if(!upd.ok) return json(500,{error:'Email verify nahi hua.'});
      return json(200,{success:true,message:'Recovery email verify ho gaya.'});
    }

    const password = String(data.password || '');
    const isSignup = url.pathname === '/auth/signup';

    if (password.length < 8 || password.length > 128) return json(400,{error:'Password 8-128 characters ka hona chahiye.'});

    if (isSignup) {
      const username = String(data.username || '').trim();
      const email = String(data.email || '').trim().toLowerCase();
      const confirmPassword = String(data.confirmPassword || '');
      if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return json(400,{error:'Username 3-20 characters ka hona chahiye.'});
      if (!validEmail(email)) return json(400,{error:'Valid email address compulsory hai.'});
      if (data.agree !== true) return json(400,{error:'18+ aur Terms accept karna zaroori hai.'});
      if (password !== confirmPassword) return json(400,{error:'Password aur Confirm Password match nahi karte.'});

      const headers = { apikey:key, 'Content-Type':'application/json' };
      if (key.startsWith('eyJ')) headers.Authorization = 'Bearer ' + key;
      const usernameLookup = await userDb(base,key,'milo_users?username=ilike.'+encodeURIComponent(username.replace(/_/g,'\\_'))+'&select=id&limit=1');
      if (!usernameLookup.ok) return json(500,{error:'Username check nahi ho paya.'});
      if ((await usernameLookup.json()).length) return json(409,{error:'Ye username pehle se registered hai.'});
      const emailLookup = await userDb(base,key,'milo_users?email=eq.'+encodeURIComponent(email)+'&select=id&limit=1');
      if (!emailLookup.ok) return json(500,{error:'Email check nahi ho paya. Database migration check karein.'});
      if ((await emailLookup.json()).length) return json(409,{error:'Ye email pehle se registered hai.'});

      const salt=crypto.randomBytes(16).toString('hex');
      const code=String(crypto.randomInt(100000,1000000));
      const exp=new Date(Date.now()+15*60*1000).toISOString();
      const created=await userDb(base,key,'milo_users',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify({username,email,password_hash:salt+':'+hashPassword(password,salt),email_verified:false,email_verify_hash:otpHash(code),email_verify_expires:exp,email_verify_attempts:0})});
      if(!created.ok){console.error('Signup database error:',await created.text());return json(400,{error:'Account create nahi hua. Dobara try karo.'});}
      const rows=await created.json();
      if(!rows.length) return json(500,{error:'Account create nahi hua.'});
      try {
        await sendAccountEmail(email,'Your Milo Neon verification code',`<p>Namaste ${esc(username)},</p><p>Aapka Milo Neon signup OTP:</p><h1 style="letter-spacing:6px">${code}</h1><p>Ye OTP 15 minute tak valid hai. Ise kisi ke saath share na karein.</p>`);
      } catch(mailError) {
        console.error('Signup email failed:',mailError.message);
        await userDb(base,key,'milo_users?id=eq.'+encodeURIComponent(rows[0].id),{method:'DELETE'});
        return json(503,{error:'Verification OTP email nahi bhej paye. Email settings check karke dobara try karein.'});
      }
      otpResendAt.set(email,Date.now());
      return json(201,{success:true,pendingVerification:true,email,message:'6-digit OTP email par bheja hai. OTP verify karke account activate karein.'});
    }

    // Login accepts email. Username is accepted only as a compatibility path for
    // existing accounts that have not yet added a recovery email.
    const identifier=String(data.identifier || data.email || data.username || '').trim();
    if (!identifier || identifier.length>254) return json(400,{error:'Email address daalo.'});
    const isEmail=validEmail(identifier);
    const filter=isEmail
      ? 'milo_users?email=eq.'+encodeURIComponent(identifier.toLowerCase())
      : 'milo_users?username=ilike.'+encodeURIComponent(identifier.replace(/_/g,'\\_'));
    const lookup=await userDb(base,key,filter+'&select=id,username,password_hash,email,email_verified&limit=1');
    if(!lookup.ok){console.error('Login lookup error:',await lookup.text());return json(500,{error:'Database lookup failed'});}
    const user=(await lookup.json())[0];
    const who=identifier.toLowerCase();
    const f=loginFails.get(who);
    if(f && f.n>=10 && Date.now()<f.until) return json(429,{error:'15 minute baad try karo.'});
    if(!user || !validPassword(password,user.password_hash)) {
      loginFails.set(who,{n:f && Date.now()<f.until?f.n+1:1,until:Date.now()+900000});
      return json(401,{error:'Email/username ya password galat hai.'});
    }
    if(user.email && user.email_verified!==true) return json(403,{error:'Pehle apna email OTP verify karo.'});
    loginFails.delete(who);
    createSession(res,user);
    return json(200,{success:true,username:user.username});

  } catch(error) {
    console.error('Auth error:',error.message);
    return json(500,{error:'Server error. Dobara try karo.'});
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

  // Protected diagnostic: checks Brevo sender status without exposing the API key.
  if (req.method === 'GET' && url.pathname === '/admin/brevo-senders') {
    const apiKey = process.env.BREVO_API_KEY;
    const configuredFrom = process.env.MAIL_FROM || '';
    if (!apiKey || !configuredFrom) {
      res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ ok: false, error: 'BREVO_API_KEY ya MAIL_FROM Render environment mein missing hai.' }));
    }
    try {
      const check = await fetch('https://api.brevo.com/v3/senders', {
        headers: { 'api-key': apiKey, Accept: 'application/json' }
      });
      const payload = await check.json().catch(() => ({}));
      res.writeHead(check.ok ? 200 : check.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      if (!check.ok) {
        return res.end(JSON.stringify({ ok: false, status: check.status, error: payload.message || payload.code || 'Brevo sender check failed' }));
      }
      const senders = Array.isArray(payload.senders) ? payload.senders : [];
      const matching = senders.filter(sender => String(sender.email || '').toLowerCase() === configuredFrom.toLowerCase());
      return res.end(JSON.stringify({
        ok: true,
        configuredFrom,
        senderFound: matching.length > 0,
        senderActive: matching.some(sender => sender.active === true),
        senders: senders.map(sender => ({ email: sender.email || null, name: sender.name || null, active: sender.active === true }))
      }));
    } catch (error) {
      console.error('Brevo sender check failed:', error.message);
      res.writeHead(502, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ ok: false, error: 'Brevo API se connect nahi ho paya.' }));
    }
  }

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
    const done = async (table, col, value) => {
      const r = await sdb(table + '?' + col + '=eq.' + encodeURIComponent(value), { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ resolved_at: new Date().toISOString() }) });
      if (!r.ok) throw new Error(await r.text());
    };
    const id = url.searchParams.get('id');
    if (id && url.pathname === '/admin/resolve') await done('reports', 'rid', id);
    if (id && url.pathname === '/admin/deleted') await done('delete_requests', 'user_id', id);
    res.writeHead(303, { Location: '/admin' });
    return res.end();
  }

  const reports = await makeCalls.db('reports?select=*&order=created_at.desc&limit=200');
  const button = (path, uid, label) => `<form method="post" action="/admin/${path}?uid=${encodeURIComponent(uid)}"><button>${label}</button></form>`;
  const ist = t => esc(new Date(t).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }));
  const action = (path, id, label) => `<form method="post" action="/admin/${path}?id=${encodeURIComponent(id)}"><button>${label}</button></form>`;
  const due = r => Date.parse(r.created_at) + (REASONS[r.reason] || REASONS.other)[1] * 3600000;
  reports.sort((x, y) => !!x.resolved_at - !!y.resolved_at || due(x) - due(y));
  const cards = reports.map(r => `<div class="card"><small>${ist(r.created_at)}</small><p>${esc(r.by_name)} ne <b>${esc(r.target_name)}</b> ko report kiya<br>${esc((REASONS[r.reason] || REASONS.other)[0])}</p>${r.resolved_at
    ? '<small>Resolved: ' + ist(r.resolved_at) + '</small><br>'
    : '<p>' + (Date.now() > due(r) ? '⚠️ DEADLINE NIKAL GAYI: ' : 'Action karo: ') + ist(due(r)) + '</p>' + action('resolve', r.rid, 'Resolved')}${banned.has(r.target_uid)
    ? '<span class="badge rejected">banned</span><br>' + button('unban', r.target_uid, 'Unban')
    : button('ban', r.target_uid, 'Ban karo')}</div>`).join('');
  const dr = await sdb('delete_requests?resolved_at=is.null&select=*&order=created_at.asc');
  const requests = dr.ok ? await dr.json() : [];
  const deletes = requests.map(d => `<div class="card"><small>${ist(d.created_at)}</small><p>${esc(d.username)} (ID ${esc(d.user_id)}) account delete chahta hai</p>${action('deleted', d.user_id, 'Ho gaya')}</div>`).join('');
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(shell('<h1>Admin dashboard</h1>' + stats([['Online', users.size], ['Reports', reports.length], ['Banned', banned.size]]) +
    `<div class="grid">${cards || 'Koi report nahi'}</div><h2>Delete requests</h2><div class="grid">${deletes || 'Koi request nahi'}</div>`, 'admin', '/admin'));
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

// ---------------- PAID MESSAGES ----------------

const messages = require('./messages')({
  getSession,
  isOnline: id => [...users.values()].some(u => u.creator === id),
  isBanned: uid => banned.has(uid),
  isBlocked: (a, b) => blocked.has(key(a, b)),
  report: async (by, target, byName, targetName, reason) => {
    const r = Object.hasOwn(REASONS, reason) ? reason : 'other';
    await makeCalls.db('reports', { reporter_uid: by, target_uid: target, by_name: byName, target_name: targetName, reason: r });
    blocked.add(key(by, target));
    reportAlert(target, targetName, r);
  }
});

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
  if (url.pathname === '/account/delete-request') return deleteRequest(req, res);

  if (buy(req, res, url, getSession(req))) return;
  if (payouts(req, res, url)) return;
  if (messages(req, res, url)) return; // creators se pehle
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

          makeCalls.db('reports', { reporter_uid: u.uid, target_uid: t.uid, by_name: u.name, target_name: t.name, reason: Object.hasOwn(REASONS, m.reason) ? m.reason : 'other' })
            .catch(e => console.error('Report save:', e.message));

          reportAlert(t.uid, t.name, Object.hasOwn(REASONS, m.reason) ? m.reason : 'other');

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
