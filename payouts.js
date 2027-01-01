// creator withdrawal + admin approval
const crypto = require('crypto');
const { db } = require('./calls');
const { shell, adminCheck } = require('./dash');
const { ADMIN_KEY } = process.env;
const RATE = Number(process.env.PAYOUT_RATE) || 0; // 1 coin = kitne rupaye
const MIN = Math.max(1, parseInt(process.env.PAYOUT_MIN, 10) || 100);
const LABEL = { requested: 'Pending', approved: 'Approved', paid: 'Paid', rejected: 'Rejected' };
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
      const f = await form(req), action = f.get('action'), ref = (f.get('ref') || '').trim().slice(0, 40);
      if (!['approved', 'paid', 'rejected'].includes(action)) return page('Galat action', 400, 'admin');
      if (action === 'paid' && !ref) return page('Payment reference (UTR) daalo', 400, 'admin');
      await db('rpc/decide_payout', { p_id: Number(f.get('id')), p_action: action, p_ref: ref });
      return back();
    }
    const [r, list] = await Promise.all([db('rpc/platform_report', {}), db('payout_requests?select=*,creator_id&order=created_at.desc&limit=100')]);
    return page(`<h1>Withdrawals</h1><p>Total kharch: ${r.spent} coin · Creator: ${r.creator} · Platform: ${r.platform}</p>` + list.map(x => `<div class="card"><b>Rs ${esc(x.amount_rupees)}</b> (${esc(x.coins_requested)} coin) · ${esc(LABEL[x.status] || x.status)}<br>UPI: <b>${esc(x.upi_id)}</b><br><small>Creator ${esc(x.creator_id)}<br>UTR: ${esc(x.payment_reference)} · ${esc(new Date(x.created_at).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }))}</small>
${['requested', 'approved'].includes(x.status) ? `<form method="post"><input type="hidden" name="id" value="${x.id}">${x.status === 'requested' ? '<button name="action" value="approved">Approve</button>' : '<input name="ref" placeholder="UPI UTR"><button name="action" value="paid">Paid mark karo</button>'} <button class="alt" name="action" value="rejected">Reject</button></form>` : ''}</div>`).join(''), 200, 'admin');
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
    const body = await form(req), coins = Number(body.get('coins')), upi = (body.get('upi') || '').trim();
    if (!RATE || !Number.isInteger(coins) || coins < MIN) return page('Kam se kam ' + MIN + ' coin', 400);
    if (!/^[\w.-]{2,60}@[a-zA-Z]{2,30}$/.test(upi)) return page('UPI ID sahi daalo', 400);
    const ok = await db('rpc/request_payout', { p_creator: c.id, p_coins: coins, p_rate: RATE, p_upi: upi });
    return ok ? back() : page('Itne withdrawable coins nahi hain', 400);
  }
  const [[w], list] = await Promise.all([
    db(`creator_wallets?creator_id=eq.${c.id}&select=withdrawable_coins`),
    db(`payout_requests?creator_id=eq.${c.id}&order=created_at.desc&limit=30`)
  ]);
  page(`<p><a class="btn" href="/creator/me">← Dashboard par wapas</a></p><h1>Withdrawal</h1><p>Withdraw ho sakte hain: <b>${w?.withdrawable_coins || 0}</b> coin</p>${RATE ? `<form method="post"><input name="coins" id="c" type="number" min="${MIN}" placeholder="Coins (min ${MIN})" required oninput="a.textContent = (this.value * ${RATE}).toFixed(2)"> <input name="upi" placeholder="Aapki UPI ID" maxlength="90" required> <p>Milenge: Rs <b id="a">0</b></p><button>Request bhejo</button></form><p><small>1 coin = Rs ${RATE}</small></p>` : '<p>Withdrawal abhi band hai.</p>'}
<h2>History</h2>${list.map(x => `<p>${esc(x.coins_requested)} coin · Rs ${esc(x.amount_rupees)} · ${esc(LABEL[x.status] || x.status)} · ${esc(x.upi_id)} ${esc(x.payment_reference)}</p>`).join('') || '<p>Koi request nahi'}`);
}

module.exports = (req, res, url) => {
  const p = url.pathname;
  if (p !== '/creator/withdraw' && p !== '/admin/payouts') return false;
  run(req, res, p).catch(e => { console.error(e.message); if (!res.headersSent) { res.writeHead(500); res.end('Kuch gadbad hui'); } });
  return true;
};
