// Milo Neon: creator live, call request, test coins
const crypto = require('crypto');
const { SUPABASE_URL, SUPABASE_KEY } = process.env;

async function db(p, body) {
  const headers = { apikey: SUPABASE_KEY, 'Content-Type': 'application/json' };
  if (SUPABASE_KEY.startsWith('eyJ')) headers.Authorization = 'Bearer ' + SUPABASE_KEY;
  const r = await fetch(`${SUPABASE_URL}/rest/v1/${p}`, { method: body ? 'POST' : 'GET', headers, body: body && JSON.stringify(body) });
  if (!r.ok) throw new Error('DB ' + r.status + ' ' + await r.text());
  const t = await r.text();
  return t ? JSON.parse(t) : null;
}

const sign = s => crypto.createHmac('sha256', String(SUPABASE_KEY)).update(s).digest('hex');
const token = id => { const s = id + '.' + (Date.now() + 43200000); return s + '.' + sign(s); };
function verify(t) {
  const [id, exp, mac] = String(t).split('.');
  return mac === sign(id + '.' + exp) && Date.now() < Number(exp) ? id : null;
}

// gift -> coin (daam sirf server tay karta hai)
const GIFTS = new Map([['🌹', 10], ['🍫', 20], ['👑', 50]]);

module.exports = ({ send, end, leaveQueue }) => {
  const live = new Map(); // creator id -> user

  const pay = (uid, id, rate) => db('rpc/gift', { p_uid: uid, p_creator: id, p_coins: rate });
  const info = (u, text) => send(u, { type: 'info', text });

  function cancel(u) {
    const c = u.asking;
    if (c) { clearTimeout(c.wait); c.req = null; u.asking = null; send(c, { type: 'cancel' }); }
    if (u.req) { clearTimeout(u.wait); const v = u.req; u.req = v.asking = null; info(v, 'Creator ne call nahi li'); }
  }

  function leave(u) {
    cancel(u);
    if (u.creator && live.get(u.creator) === u) live.delete(u.creator);
  }

  const timer = (a, b, ms) => {
    clearTimeout(a.timer);
    a.ends = b.ends = Date.now() + ms;
    a.timer = b.timer = setTimeout(() => end(a, 'time'), ms);
  };

  async function handle(u, m) {
    if (m.type === 'creator') {
      const id = verify(m.token);
      const [c] = id ? await db(`creators?id=eq.${id}&status=eq.approved&select=name,rate_coins`) : [];
      if (!c) return info(u, 'Link purana hai. Dashboard se dobara Live jao');
      const old = live.get(id);
      if (old && old !== u) { end(old, 'stop'); leave(old); old.creator = null; }
      u.creator = id; u.name = c.name; u.rate = c.rate_coins; live.set(id, u);
      return send(u, { type: 'live' });
    }

    if (m.type === 'call') {
      end(u, 'next'); cancel(u); leaveQueue(u);
      u.name = String(m.name || '').trim().slice(0, 30);
      if (u.creator) return;
      const coins = await db('rpc/wallet', { p_uid: u.uid });
      send(u, { type: 'coins', coins });
      const c = live.get(m.creator);
      if (!c || c.peer || c.req || c.busy) return info(u, 'Creator abhi busy ya offline hai');
      if (coins < c.rate) return send(u, { type: 'nocoins' });
      c.req = u; u.asking = c;
      c.wait = setTimeout(() => cancel(u), 30000);
      send(c, { type: 'request', name: u.name });
      return info(u, 'Creator ko request bheji hai...');
    }

    const v = u.req;
    if (m.type === 'reject') return cancel(u);
    if (m.type === 'accept' && v && !u.busy) {
      u.busy = true; clearTimeout(u.wait); u.req = v.asking = null;
      try {
        const coins = await pay(v.uid, u.creator, u.rate);
        if (coins < 0) return info(v, 'Call shuru nahi ho payi');
        send(v, { type: 'coins', coins });
        u.peer = v; v.peer = u; u.last = v; v.last = u;
        u.match = v.match = crypto.randomUUID();
        v.rate = u.rate; v.payer = true; u.payer = false;
        timer(u, v, 60000);
        send(v, { type: 'match', match: v.match, caller: true, ms: 60000, paid: true, rate: v.rate });
        send(u, { type: 'match', match: u.match, caller: false, ms: 60000, paid: true, rate: v.rate });
      } finally { u.busy = false; }
    }

    if (m.type === 'extend' && u.payer && !u.busy && u.peer?.creator && m.match === u.match) {
      const c = u.peer;
      u.busy = true;
      try {
        const coins = await pay(u.uid, c.creator, u.rate);
        if (coins < 0) return send(u, { type: 'nocoins' });
        send(u, { type: 'coins', coins });
        if (u.peer !== c) return;
        const ms = u.ends - Date.now() + 60000;
        timer(u, c, ms);
        send(u, { type: 'time', match: u.match, ms });
        send(c, { type: 'time', match: u.match, ms });
      } finally { u.busy = false; }
    }
  }

  async function gift(u, m) {
    const price = GIFTS.get(m.gift), c = u.peer;
    if (!price || !u.payer || u.busy || !c?.creator || m.match !== u.match) return;
    u.busy = true;
    try {
      const coins = await db('rpc/gift', { p_uid: u.uid, p_creator: c.creator, p_coins: price });
      if (coins < 0) return send(u, { type: 'info', text: 'Gift ke liye coin kam hain' });
      send(u, { type: 'coins', coins });
      const msg = { type: 'gift', gift: m.gift, coins: price };
      send(u, { ...msg, mine: true });
      if (u.peer === c) send(c, msg);
    } finally { u.busy = false; }
  }

  // true matlab message yahin sambhal liya
  function msg(u, m) {
    if (m.type === 'find' || m.type === 'stop') {
      cancel(u);
      if (u.creator && m.type === 'find') return true;
      if (u.creator) leave(u);
      return false;
    }
    if (!['creator', 'call', 'accept', 'reject', 'extend', 'gift'].includes(m.type)) return false;
    (m.type === 'gift' ? gift(u, m) : handle(u, m)).catch(e => { console.error(e.message); info(u, 'Kuch gadbad hui'); });
    return true;
  }

  const list = () => [...live].filter(([, u]) => !u.peer && !u.req).map(([id, u]) => ({ id, name: u.name, rate: u.rate }));

  return { msg, leave, list };
};
module.exports.token = token;
module.exports.db = db;
