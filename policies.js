// Milo Neon: Terms, Privacy, Refund, Contact pages
const MAIL = '<a href="mailto:Miloneon.partners@gmail.com">Miloneon.partners@gmail.com</a>';

const pages = {
'/terms': ['Terms of Use and Community Rules', `
<p>Milo Neon is a random and creator video chat service. By using it you accept these terms.</p>
<h2>Who can use it</h2><p>Only people aged 18 or above.</p>
<h2>Not allowed</h2><p>Anything involving minors; nudity, sexual content or acts; abuse, harassment, threats or hate; fraud; impersonation or morphed or AI-faked media of a person; recording without permission; sharing other people's private information; malware; infringing others' rights; and anything else that is unlawful.</p>
<h2>If you break the rules</h2><p>We may remove content, suspend or end your account at once, keep records and report unlawful acts to the authorities. You may also face penalty or punishment under the law.</p>
<h2>Coins and gifts</h2><p>Creators set their own per-minute call rate. Gifts cost the number of coins shown. Each message to a creator costs 10 coins; a reply is not guaranteed and sent messages are not refunded. Any charge for random calls is shown in the app. Coins have no cash value for users and cannot be transferred. Coins are bought by UPI and added after we verify the payment.</p>
<h2>Creators</h2><p>Only female accounts can apply. Creators need admin approval and must upload only their own photo. The creator share is 50% of coins. Withdrawals are requested from the dashboard, calculated at 1 coin = Rs 0.9 and paid after admin review.</p>
<h2>Your safety</h2><p>Other people may capture your video. Never share OTPs, bank details, your address or other private information.</p>`],

'/privacy': ['Privacy Policy', `
<h2>What we store</h2><p>Email, username or User ID, gender and hashed password; a random ID kept in your browser; coin balance, call and gift records; UPI payment reference (UTR) and amount; for creators, name, contact, photo and payout details; and reports with the IDs, names and time involved.</p>
<h2>Video and chat</h2><p>We do not record video or save in-call chat; it passes through our server. Messages you send to creators, and their replies, are saved and may be reviewed for safety complaints or legal requests. Video usually travels directly between devices, so the other person may be able to see your IP address.</p>
<h2>Services we use</h2><p>Render (hosting), Supabase (database), Google STUN (call connection) and an email service to send OTPs.</p>
<h2>Why we use data</h2><p>To run accounts, calls, coins and payouts, to keep users safe and to meet legal duties. We do not sell your data. We share it with authorities when the law requires.</p>
<h2>Keeping and deleting data</h2><p>Registration details are kept for at least 180 days after an account is closed, and removed content and related records for at least 180 days. Email ${MAIL} to ask for correction or deletion. Records the law requires us to keep are retained.</p>`],

'/refund': ['Refund and Cancellation Policy', `
<p>Coins are bought by UPI and added after we verify the payment.</p>
<h2>When you can get a refund</h2><p>If money was debited but coins were not added, or you were charged twice for the same purchase. Ask within 7 days of the payment.</p>
<h2>When there is no refund</h2><p>Coins already used on calls, gifts or messages, accounts banned for breaking the rules, and requests made after 7 days, except where the law requires a refund.</p>
<h2>How to ask</h2><p>Email ${MAIL} with your payment reference, amount and date. Never send card numbers, PINs or OTPs. Approved refunds go to the original payment method and are started within 7 working days.</p>`],

'/contact': ['Contact and Grievance Redressal', `
<p>Grievance Officer: Prabuddha Shirsath<br>Email: ${MAIL}</p>
<p>We acknowledge complaints within 24 hours and resolve them within 7 days. Requests to remove unlawful content are handled within 36 hours. Complaints about nudity, sexual content, impersonation or morphed images are acted on within 2 hours.</p>
<p>If you are unhappy with our decision, or get none, you can appeal to the Grievance Appellate Committee within 30 days.</p>`]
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
