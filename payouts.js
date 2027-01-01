// creator withdrawal + admin approval
const crypto = require('crypto');
const { db } = require('./calls');
const { shell, adminCheck } = require('./dash');
const { ADMIN_KEY } = process.env;
const RATE = Number(process.env.PAYOUT_RATE) || 0; // 1 coin = kitne rupaye
const fails = new Map();
const esc = t => String(t ?? '').replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const form = req => new Promise((ok, no) => {
  let b = '';
  req.on('data', d => { b += d; if (b.length > 2000) { req.destroy(); no(new Error('bada')); } });
  req.on('end', () => ok(new URLSearchParams(b)));
});

async function run(req, res, p) {
  const post = req.method === 'POST';
  const page = (html, code = 200, role = 'creator') => {
    res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(shell(html, role, p));
  };
  const ask = () => { res.writeHead(401, { 'WWW-Authenticate': `Basic realm="${p === '/admin/payouts' ? 'Milo Admin' : 'Milo Creator'}"` }); res.end('Login zaroori hai'); };
  const back = () => { res.writeHead(303, { Location: p }); res.end(); };
  if (post && req.headers['sec-fetch-site'] !== 'same-origin') return page('Mana hai', 403);
  const t = Buffer.from(String(req.headers.authorization || '').split(' ')[1] || '', 'base64').toString();
  const i = t.indexOf(':'), user = t.slice(0, i).trim().toLowerCase(), pass = t.slice(i + 1);

  if (p === '/admin/payouts') {
    const a = ADMIN_KEY && adminCheck(req, pass, ADMIN_KEY);
    if (a === 'locked') return page('15 minute baad try karo', 429, 'admin');
    if (a !== 'ok') return ask();
    if (post) {
      const f = await form(req), ok = f.get('action') === 'paid', ref = (f.get('ref') || '').trim().slice(0, 40);
      if (ok && !ref) return page('Payment reference (UTR) daalo', 400, 'admin');
      await db('rpc/decide_payout', { p_id: Number(f.get('id')), p_ok: ok, p_ref: ref });
      return back();
    }
    const [r, list] = await Promise.all([db('rpc/platform_report', {}), db('payout_requests?select=*,creator_id&order=created_at.desc&limit=100')]);
    return page(`<h1>Withdrawals</h1><p>Total kharch: ${r.spent} coin · Creator: ${r.creator} · Platform: ${r.platform}</p>` + list.map(x => `<div class="card"><b>Rs ${esc(x.amount_rupees)}</b> (${esc(x.coins_requested)} coin) · ${esc(x.status)}<br><small>Creator ${esc(x.creator_id)} ${esc(x.payment_reference)}</small>
${x.status === 'requested' ? `<form method="post"><input type="hidden" name="id" value="${x.id}"><input name="ref" placeholder="UPI UTR"><button name="action" value="paid">Paid mark karo</button> <button class="alt" name="action" value="rejected">Reject</button></form>` : ''}</div>`).join(''), 200, 'admin');
  }

  if (!/^[a-z0-9_]{3,20}$/.test(user)) return ask();
  const f = fails.get(user);
  if (f && f.n >= 10 && Date.now() < f.until) return page('15 minute baad try karo', 429);
  const [c] = await db(`creators?username=eq.${user}&status=eq.approved&select=id,contact,pass_hash`);
  const [salt, hash] = c ? c.pass_hash.split(':') : [];
  if (!c || !crypto.timingSafeEqual(Buffer.from(hash, 'hex'), crypto.scryptSync(pass, salt, 32))) {
    fails.set(user, { n: f && Date.now() < f.until ? f.n + 1 : 1, until: Date.now() + 900000 });
    return ask();
  }
  fails.delete(user);
  if (post) {
    const coins = Number((await form(req)).get('coins'));
    if (!RATE || !Number.isInteger(coins) || coins < 100) return page('Kam se kam 100 coin', 400);
    const ok = await db('rpc/request_payout', { p_creator: c.id, p_coins: coins, p_rate: RATE });
    return ok ? back() : page('Itne withdrawable coins nahi hain', 400);
  }
  const [[w], list] = await Promise.all([
    db(`creator_wallets?creator_id=eq.${c.id}&select=withdrawable_coins`),
    db(`payout_requests?creator_id=eq.${c.id}&order=created_at.desc&limit=30`)
  ]);
  page(`<h1>Withdrawal</h1><p>Withdraw ho sakte hain: <b>${w?.withdrawable_coins || 0}</b> coin</p>${RATE ? `<form method="post"><input name="coins" type="number" min="100" placeholder="Coins (min 100)" required> <button>Request bhejo</button></form><p><small>1 coin = Rs ${RATE}</small></p>` : '<p>Withdrawal abhi band hai.</p>'}
<h2>History</h2>${list.map(x => `<p>${esc(x.coins_requested)} coin · Rs ${esc(x.amount_rupees)} · ${esc(x.status)}</p>`).join('') || '<p>Koi request nahi'}<p><a href="/creator/me">Wapas</a></p>`);
}

module.exports = (req, res, url) => {
  const p = url.pathname;
  if (p !== '/creator/withdraw' && p !== '/admin/payouts') return false;
  run(req, res, p).catch(e => { console.error(e.message); if (!res.headersSent) { res.writeHead(500); res.end('Kuch gadbad hui'); } });
  return true;
};
