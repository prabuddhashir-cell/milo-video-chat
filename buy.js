// Milo Neon: UPI se coin kharidna, admin approve karta hai
const crypto = require('crypto');
const { db } = require('./calls');
const { UPI_ID, ADMIN_KEY } = process.env;

// coin_purchases table ke rule se match hona zaroori hai
const PACKS = [
  { pack_code: 'P50', amount_paise: 5000, paid_coins: 50, bonus_coins: 0 },
  { pack_code: 'P100', amount_paise: 10000, paid_coins: 100, bonus_coins: 20 }
];
const view = p => ({ rupees: p.amount_paise / 100, coins: p.paid_coins + p.bonus_coins });

const esc = t => String(t).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const body = req => new Promise((ok, no) => {
  let b = '';
  req.on('data', d => { b += d; if (b.length > 2000) { req.destroy(); no(new Error('bada')); } });
  req.on('end', () => ok(b));
});
const json = (res, status, data) => {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
};
const sameSite = req => req.headers['sec-fetch-site'] === 'same-origin';

async function buy(req, res, session) {
  if (!UPI_ID) return json(res, 503, { error: 'Coin kharidna abhi band hai' });
  if (!session) return json(res, 401, { error: 'Pehle login karo' });
  const uid = 'user:' + session.id, mine = 'coin_purchases?uid=eq.' + encodeURIComponent(uid);
  if (req.method !== 'POST') {
    const rows = await db(mine + '&select=amount_paise,paid_coins,bonus_coins,status&order=created_at.desc&limit=5');
    return json(res, 200, { upi: UPI_ID, packs: PACKS.map(p => [view(p).rupees, view(p).coins]), list: rows.map(p => ({ ...view(p), status: p.status })) });
  }
  if (!sameSite(req)) return json(res, 403, { error: 'Mana hai' });
  const data = JSON.parse(await body(req)), pack = PACKS.find(p => view(p).rupees === data.rupees), utr = String(data.utr || '').trim();
  if (!pack || !/^\d{12}$/.test(utr)) return json(res, 400, { error: '12 ank ka UTR number daalo' });
  if ((await db(mine + '&status=eq.pending&select=id')).length >= 3) return json(res, 429, { error: 'Pehle wali requests approve hone do' });
  try {
    await db('coin_purchases', { id: crypto.randomUUID(), uid, utr, ...pack });
  } catch (e) {
    console.error(e.message);
    return json(res, 409, { error: 'Ye UTR pehle use ho chuka hai, ya request save nahi hui' });
  }
  json(res, 200, { ok: true });
}

async function admin(req, res) {
  const auth = Buffer.from(String(req.headers.authorization || '').split(' ')[1] || '', 'base64').toString();
   const { adminCheck } = require('./dash');
  const a = ADMIN_KEY && adminCheck(req, auth.slice(auth.indexOf(':') + 1).trim(), ADMIN_KEY.trim());
  if (a === 'locked') { res.writeHead(429); return res.end('15 minute baad try karo'); }
  if (a !== 'ok') {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Milo Admin"' });
    return res.end('Login zaroori hai');
  }
  if (req.method === 'POST') {
  if (!sameSite(req)) { res.writeHead(403); return res.end(); }

  const f = new URLSearchParams(await body(req));
  const id = f.get('id');
  const action = f.get('action');

  if (/^[0-9a-f-]{36}$/.test(id)) {
    if (action === 'verify') {
      await db('rpc/verify_purchase', { p_id: id });
    } else if (action === 'approve' || action === 'reject') {
      await db('rpc/decide_purchase', {
        p_id: id,
        p_ok: action === 'approve'
      });
    }
  }

  res.writeHead(303, { Location: '/admin/coins' });
  return res.end();
}
  const list = await db('coin_purchases?select=*&order=created_at.desc&limit=100');
  const ids = [...new Set(list.map(p => p.uid.replace('user:', '')))];
  const users = ids.length ? await db('milo_users?select=id,username&id=in.(' + ids.map(encodeURIComponent).join(',') + ')') : [];
  const name = uid => users.find(u => 'user:' + u.id === uid)?.username || uid;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end('<meta name="viewport" content="width=device-width"><h1>Coin requests</h1><p>Approve sirf tab, jab bank mein isi UTR ka paisa dikhe.</p>' +
    (list.map(p => `<p><b>${esc(name(p.uid))}</b> Rs ${view(p).rupees} = ${view(p).coins} coin<br>UTR: ${esc(p.utr)}<br>${esc(p.status)}
${p.status === 'pending' ? `<form method="post">
<input type="hidden" name="id" value="${esc(p.id)}">
${p.payment_verified
  ? '<b>Payment Verified ✓</b><br><button name="action" value="approve">Approve</button>'
  : '<button name="action" value="verify">Verify Payment</button>'}
<button name="action" value="reject">Reject</button>
</form>` : ''}</p>`).join('') || '<p>Koi request nahi') );
}

module.exports = (req, res, url, session) => {
  const run = url.pathname === '/buy' ? buy : url.pathname === '/admin/coins' ? admin : null;
  if (!run) return false;
  run(req, res, session).catch(e => { console.error(e.message); if (!res.headersSent) json(res, 500, { error: 'Kuch gadbad hui' }); });
  return true;
};
