// Milo Neon: admin + creator dashboard ka common design
const esc = t => String(t).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');

const CSS = `:root{color-scheme:dark;--bg:#0d0919;--panel:#17112b;--line:#ffffff17;--muted:#a79dbd;--violet:#8b5cf6;--cyan:#55e6ef}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 90% 0,#3a1f70,transparent 40%),var(--bg);color:#f8f5ff;font:15px system-ui;min-height:100vh}
a{color:var(--cyan)}h1{margin:0 0 16px;font-size:24px}h2{font-size:17px;margin:0 0 10px}small{color:var(--muted)}
.side{display:flex;gap:6px;align-items:center;padding:10px 12px;background:#120d23;border-bottom:1px solid var(--line);overflow-x:auto;white-space:nowrap}
.side b{margin-right:10px;color:var(--cyan)}.side a{padding:9px 12px;border-radius:12px;color:var(--muted);text-decoration:none}
.side a.on{background:linear-gradient(90deg,var(--violet),#3b82f6);color:#fff}
main{padding:16px;max-width:1000px;margin:auto}.narrow main{max-width:440px}
.stats,.grid{display:grid;gap:12px;margin-bottom:16px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.grid{grid-template-columns:repeat(auto-fill,minmax(260px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:16px;overflow-wrap:anywhere}
.stat strong{display:block;font-size:30px;color:var(--cyan)}
.badge{float:right;padding:3px 10px;border-radius:99px;background:#ffd16622;color:#ffd166;font-size:12px}
.approved{background:#5ce1a122;color:#5ce1a1}.rejected{background:#ff4fa322;color:#ff4fa3}
input,button,.btn{font:inherit;padding:11px 14px;border:1px solid var(--line);border-radius:12px;margin:4px 0;background:#21183b;color:#fff}
input:not([type=checkbox]):not([type=hidden]){width:100%}button,.btn{display:inline-block;cursor:pointer;font-weight:700;background:linear-gradient(90deg,var(--violet),#3b82f6);text-decoration:none}
button.alt{background:#2b2144}img{max-width:150px;width:100%;border-radius:14px;display:block;margin:8px 0}`;

// role: 'admin', 'creator' ya khali (login/apply form)
function shell(body, role, path) {
  const links = role === 'admin' ? [['/admin', 'Dashboard'], ['/admin/creators', 'Creators'], ['/admin/coins', 'Coins'], ['/admin/payouts', 'Payouts'], ['/', 'Website']]
    : role === 'creator' ? [['/creator/me', 'Dashboard'], ['/', 'Website']] : [];
  const nav = links.length ? `<nav class="side"><a href="/"><b>Milo Neon</b></a>${links.map(([h, n]) => `<a href="${h}"${h === path ? ' class="on"' : ''}>${n}</a>`).join('')}</nav>` : '';
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Milo Neon</title><style>${CSS}</style><body class="${role ? '' : 'narrow'}">${nav}<main>${body}</main>`;
}

const stats = list => `<div class="stats">${list.map(([n, v]) => `<div class="card stat"><small>${n}</small><strong>${esc(v)}</strong></div>`).join('')}</div>`;

// admin password: 10 galat try = 15 minute lock (per IP)
const fails = new Map();
function adminCheck(req, pass, key) {
  const ip = req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || '').split(',').pop().trim() || req.socket.remoteAddress;
  const f = fails.get(ip), active = f && Date.now() < f.until;
  if (active && f.n >= 10) return 'locked';
  if (pass.trim() === String(key).trim()) { fails.delete(ip); return 'ok'; }
  if (req.headers.authorization) fails.set(ip, { n: active ? f.n + 1 : 1, until: Date.now() + 900000 });
  return 'no';
}

module.exports = { shell, stats, adminCheck };
