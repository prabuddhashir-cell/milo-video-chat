// Milo Neon: Terms, Privacy, Refund, Contact pages
const MAIL = '<a href="mailto:Miloneon.partners@gmail.com">Miloneon.partners@gmail.com</a>';

const pages = {
'/terms': ['Terms of Use', `
<p>Milo Neon is a random and creator video chat service. By using it you accept these terms.</p>
<h2>Who can use it</h2><p>Only people aged 18 or above.</p>
<h2>Not allowed</h2><p>Nudity, sexual content or acts, abuse, threats, hate, fraud, impersonation, recording without permission, and sharing other people's private information. We may block or ban anyone who breaks these rules and may report unlawful conduct to the authorities.</p>
<h2>Coins and gifts</h2><p>Creator calls cost 10 coins per minute. Gifts cost the number of coins shown on the button. Coins have no cash value for users and cannot be transferred. Coins are bought by UPI and added after we verify the payment.</p>
<h2>Creators</h2><p>Creators need admin approval and must upload only their own photo. A creator's share of coins is shown on the creator dashboard. Payouts are not yet open.</p>
<h2>Your safety</h2><p>Other people may capture your video. Never share OTPs, bank details, your address or other private information.</p>`],

'/privacy': ['Privacy Policy', `
<h2>What we store</h2><p>A random ID kept in your browser; your coin balance and call and gift records; username and hashed password for accounts; and, for creators, name, username, contact, hashed password and photo. Reports store the IDs and names involved and the time.</p>
<h2>Video and chat</h2><p>We do not record video or save chat. Chat passes through our server. Video usually travels directly between devices, so the other person may be able to see your IP address.</p>
<h2>Services we use</h2><p>Render (hosting), Supabase (database) and Google STUN (call connection).</p>
<h2>Why we use data</h2><p>To run calls and coins, to keep users safe and to meet legal duties. We do not sell your data.</p>
<h2>Deletion</h2><p>Email ${MAIL} to ask for your data to be corrected or deleted. Some records may be kept where the law requires it.</p>`],

'/refund': ['Refund and Cancellation Policy', `
<p>Coins are bought by UPI and added after we verify the payment.</p>
<h2>When you can get a refund</h2><p>If money was debited but coins were not added, or you were charged twice for the same purchase. Ask within 7 days of the payment.</p>
<h2>When there is no refund</h2><p>Coins already used on calls or gifts, accounts banned for breaking the rules, and requests made after 7 days, except where the law requires a refund.</p>
<h2>How to ask</h2><p>Email ${MAIL} with your payment reference, amount and date. Never send card numbers, PINs or OTPs. Approved refunds go to the original payment method and are started within 7 working days.</p>`],

'/contact': ['Contact Us', `
<p>Grievance Officer: Prabuddha Shirsath<br>Email: ${MAIL}</p>
<p>We reply within 24 hours and aim to resolve complaints within 7 days. Complaints about private photos or videos are acted on within 2 hours.</p>`]
};

module.exports = (req, res, url) => {
  const page = pages[url.pathname];
  if (!page) return false;
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${page[0]} - Milo Neon</title><style>body{max-width:640px;margin:auto;padding:16px;background:#140f2e;color:#fff;font:16px/1.6 system-ui}a{color:#ffc43d}h2{font-size:1.1rem}</style></head>
<body><a href="/">Milo Neon</a><h1>${page[0]}</h1>${page[1]}
<p>Last updated: 2 January 2027</p>
<p>${Object.entries(pages).map(([u, p]) => `<a href="${u}">${p[0]}</a>`).join(' | ')}</p></body></html>`);
  return true;
};
