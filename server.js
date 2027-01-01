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
    if(!lookup.ok){console.error('Login lookup error:',await lookup.text());
