// Milo server - SEO routes plus existing video/chat signaling
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const FREE_MS = 120000, users = new Map(), blocked = new Set();
let waiting = [];
const send = (u, m) => u && !u.res.destroyed && u.res.write(`data: ${JSON.stringify(m)}\n\n`);
const key = (a, b) => [a, b].sort().join('|');
function end(u, reason) {
  waiting = waiting.filter(x => x !== u);
  const p = u.peer;
  if (!p) return;
  clearTimeout(u.timer);
  u.peer = p.peer = null;
  send(u, { type: 'end', reason }); send(p, { type: 'end', reason });
}
function find(u) {
  end(u, 'next');
  const p = waiting.find(x => x.uid !== u.uid && !blocked.has(key(x.uid, u.uid)));
  if (!p) { waiting.push(u); return send(u, { type: 'wait' }); }
  waiting = waiting.filter(x => x !== p);
  u.peer = p; p.peer = u; u.match = p.match = crypto.randomUUID();
  u.timer = p.timer = setTimeout(() => end(u, 'time'), FREE_MS);
  send(u, { type: 'match', match: u.match, caller: true, ms: FREE_MS });
  send(p, { type: 'match', match: u.match, caller: false, ms: FREE_MS });
}
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/robots.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('User-agent: *\nAllow: /\nSitemap: https://milo-video-chat.onrender.com/sitemap.xml\n');
  }
  if (url.pathname === '/sitemap.xml') {
    res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
    return res.end('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://milo-video-chat.onrender.com/</loc></url></urlset>');
  }
  if (url.pathname === '/milo-share.png') {
  res.writeHead(200, { 'Content-Type': 'image/png' });
    console.log('MILO IMAGE SIZE:', fs.statSync(path.join(__dirname, 'public', 'Milo Neon Random Video Chat Ad.png')).size);
  return fs.createReadStream(path.join(__dirname, 'public', 'Milo Neon Random Video Chat Ad.png')).pipe(res);
}
  if (url.pathname === '/online') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end(String(users.size));
  }
  if (url.pathname === '/events') {
    const id = crypto.randomUUID();
    const u = { res, uid: String(url.searchParams.get('uid') || '').slice(0, 64), peer: null };
    users.set(id, u);
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    send(u, { type: 'hello', id });
    const ping = setInterval(() => { if (!res.destroyed) res.write(': ping\n\n'); }, 20000);
    req.on('close', () => { clearInterval(ping); end(u, 'left'); users.delete(id); });
    return;
  }
  if (url.pathname === '/msg' && req.method === 'POST') {
    let body = '';
    req.on('data', d => { body += d; if (body.length > 50000) req.destroy(); });
    req.on('end', () => {
      try {
        const m = JSON.parse(body), u = users.get(m.id);
        if (!u) { res.writeHead(404); return res.end(); }
        if (m.type === 'find') find(u);
        if (m.type === 'stop') end(u, 'stop');
        if (m.type === 'chat' && u.peer && m.match === u.match) send(u.peer, { type: 'chat', match: u.match, text: String(m.text || '').slice(0, 300) });
        if (m.type === 'signal' && u.peer && m.match === u.match) send(u.peer, { type: 'signal', match: u.match, data: m.data });
        if (m.type === 'report' && u.peer) { console.log('REPORT', new Date().toISOString(), u.uid, '->', u.peer.uid); blocked.add(key(u.uid, u.peer.uid)); end(u, 'report'); }
        // Coin purchase/extension is intentionally not implemented: no wallet/payment backend was supplied.
        res.writeHead(204); res.end();
      } catch { res.writeHead(400); res.end(); }
    });
    return;
  }
  if (url.pathname === '/' || url.pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return fs.createReadStream(path.join(__dirname, 'public', 'index.html')).pipe(res);
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Not found');
});
server.listen(process.env.PORT || 3000, () => console.log('Milo chal raha hai'));
