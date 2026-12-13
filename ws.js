// iFixPhones wholesale (210iparts.com): live shipping rates, online payments (Square) and shipping labels (Shippo).
//
// Who can call it:
//   - Approved wholesale shops (signed in on 210iparts.com): get rates, pay for their own confirmed order.
//   - The shop owner (signed in to Tickets with an email in SHOP_EMAILS): check payments, buy labels.
// It never sees card or bank numbers. Square's form turns them into a one-time token in the browser.
// It reads orders with the shop's own sign-in, so the database rules still decide what it can see.
//
// Settings (Twilio → Functions → Environment Variables). Never put these anywhere else.
//   SQUARE_TOKEN      Square access token
//   SQUARE_ENV        production  or  sandbox   (sandbox = test mode, no real money)
//   SQUARE_LOCATION   Square location ID
//   SHIPPO_TOKEN      Shippo API token (shippo_live_... or shippo_test_... for free test labels)
//   SHOP_EMAILS       same as the texting function: owner emails, comma separated
//   FIREBASE_PROJECT  ifixphones-ca10e
// Optional:
//   FROM_EMAIL        email printed on labels (some carriers want one)
//   PARCEL            box size and weight: "9x6x3,8,3" = 9x6x3 inches, 8 oz box, 3 oz per screen
//   ORIGINS           extra websites allowed to call this, comma separated (https://...)
const crypto = require('crypto');
const https = require('https');

const ORIGINS = ['https://210iparts.com', 'https://www.210iparts.com', 'https://ifixphones.net', 'https://www.ifixphones.net'];
const FROM = { name: 'iFixPhones', company: 'UBRINGIFIX INC', street1: '9055 Marbach Rd', street2: 'Suite 105', city: 'San Antonio', state: 'TX', zip: '78245', country: 'US', phone: '2107733548' };
const SQ_VERSION = '2026-09-16';
const CERTS_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
let certCache = { at: 0, certs: null }, certRetryAt = 0;

/* ---------- small helpers ---------- */
function request(method, url, headers, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = body == null ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const h = Object.assign({}, headers || {});
    if (data != null) { h['Content-Length'] = Buffer.byteLength(data); if (!h['Content-Type']) h['Content-Type'] = 'application/json'; }
    const req = https.request({ method, hostname: u.hostname, path: u.pathname + u.search, headers: h, timeout: 8000 }, (r) => {
      let d = '';
      r.on('data', (c) => { d += c; });
      r.on('end', () => { let j = null; try { j = d ? JSON.parse(d) : {}; } catch (e) { j = { raw: d.slice(0, 300) }; } resolve({ status: r.statusCode, body: j }); });
    });
    req.on('timeout', () => { req.destroy(new Error('timeout')); });
    req.on('error', reject);
    if (data != null) req.write(data);
    req.end();
  });
}
function b64url(s) { return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64'); }
function str(v, n) { return String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n); }
function cents(n) { return Math.round(Number(n) * 100); }
function money(c) { return '$' + (c / 100).toFixed(2); }
class Fail extends Error { constructor(code, msg) { super(msg); this.code = code; } }

/* ---------- sign-in check (same as the texting function) ---------- */
async function googleCerts(fresh) {
  if (!fresh && certCache.certs && Date.now() - certCache.at < 3600 * 1000) return certCache.certs;
  const r = await request('GET', CERTS_URL);
  if (r.status !== 200 || !r.body || typeof r.body !== 'object') throw new Fail(503, 'Sign-in check is busy. Try again in a minute.');
  certCache = { at: Date.now(), certs: r.body }; // only good answers are kept
  return r.body;
}
async function checkToken(token, projectId) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Fail(401, 'Sign in again.');
  const head = JSON.parse(b64url(parts[0]).toString('utf8'));
  const p = JSON.parse(b64url(parts[1]).toString('utf8'));
  if (head.alg !== 'RS256' || !head.kid) throw new Fail(401, 'Sign in again.');
  let pem = (await googleCerts())[head.kid];
  if (!pem && Date.now() - certRetryAt > 60000) { certRetryAt = Date.now(); pem = (await googleCerts(true))[head.kid]; } // Google may have rotated its keys
  if (!pem) throw new Fail(401, 'Sign in again.');
  const v = crypto.createVerify('RSA-SHA256');
  v.update(parts[0] + '.' + parts[1]);
  if (!v.verify(crypto.createPublicKey(pem), b64url(parts[2]))) throw new Fail(401, 'Sign in again.');
  const now = Math.floor(Date.now() / 1000);
  if (p.aud !== projectId || p.iss !== 'https://securetoken.google.com/' + projectId) throw new Fail(401, 'Sign in again.');
  if (!(p.exp > now) || !(p.iat <= now + 300) || !p.sub) throw new Fail(401, 'Your sign-in expired. Reload the page.');
  return p;
}
function isOwner(user, context) {
  const allowed = String(context.SHOP_EMAILS || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  return !!user.email && user.email_verified === true && allowed.indexOf(String(user.email).toLowerCase()) > -1;
}

/* ---------- database, read and written as the signed-in person (rules apply) ---------- */
function fsVal(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('mapValue' in v) return fsMap(v.mapValue.fields || {});
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fsVal);
  return null;
}
function fsMap(f) { const o = {}; Object.keys(f || {}).forEach((k) => { o[k] = fsVal(f[k]); }); return o; }
function fsBase(ctx) { return 'https://firestore.googleapis.com/v1/projects/' + (ctx.FIREBASE_PROJECT || 'ifixphones-ca10e') + '/databases/(default)/documents/'; }
function fsHeaders(idToken, appCheck) {
  const h = {};
  if (idToken) h.Authorization = 'Bearer ' + idToken;
  if (appCheck) h['X-Firebase-AppCheck'] = appCheck;
  return h;
}
async function fsGet(ctx, path, idToken, appCheck) {
  const r = await request('GET', fsBase(ctx) + path, fsHeaders(idToken, appCheck));
  if (r.status === 404) return null;
  if (r.status !== 200) throw new Fail(403, 'Couldn’t read your account. Reload the page and try again.');
  return fsMap(r.body.fields || {});
}
async function fsSetPayLock(ctx, orderId, at, idToken, appCheck) {
  const body = { fields: { payLock: { integerValue: String(at) } } };
  return request('PATCH', fsBase(ctx) + 'wsorders/' + encodeURIComponent(orderId) + '?updateMask.fieldPaths=payLock', fsHeaders(idToken, appCheck), body);
}
async function fsSetPayClaim(ctx, orderId, claim, idToken, appCheck) {
  const body = { fields: { payClaim: { mapValue: { fields: { id: { stringValue: claim.id }, m: { stringValue: claim.m }, at: { integerValue: String(claim.at) } } } } } };
  return request('PATCH', fsBase(ctx) + 'wsorders/' + encodeURIComponent(orderId) + '?updateMask.fieldPaths=payClaim', fsHeaders(idToken, appCheck), body);
}

/* ---------- Square ---------- */
function sqHost(ctx) { return String(ctx.SQUARE_ENV || '').toLowerCase() === 'production' ? 'https://connect.squareup.com' : 'https://connect.squareupsandbox.com'; }
function sqCall(ctx, method, path, body) {
  if (!ctx.SQUARE_TOKEN) throw new Fail(503, 'Online payments aren’t set up yet.');
  return request(method, sqHost(ctx) + path, { Authorization: 'Bearer ' + ctx.SQUARE_TOKEN, 'Square-Version': SQ_VERSION, Accept: 'application/json' }, body);
}
const DECLINE = {
  CARD_DECLINED: 'Your card was declined. Try another card or pay by bank.',
  CVV_FAILURE: 'The security code (CVV) didn’t match.',
  ADDRESS_VERIFICATION_FAILURE: 'The ZIP code didn’t match the card.',
  INVALID_EXPIRATION: 'The expiration date isn’t right.',
  INSUFFICIENT_FUNDS: 'The card was declined for insufficient funds.',
  CARD_DECLINED_VERIFICATION_REQUIRED: 'Your bank needs you to verify this payment. Try again and complete the check.',
  CARD_EXPIRED: 'That card is expired.',
  GENERIC_DECLINE: 'Your card was declined. Try another card or pay by bank.',
  INVALID_ACCOUNT: 'That bank account can’t be used. Try another one.',
  INSUFFICIENT_PERMISSIONS: 'Online payments aren’t set up right yet. Call us.',
};
function sqError(r) {
  const e = (r.body && r.body.errors && r.body.errors[0]) || {};
  return DECLINE[e.code] || (e.category === 'PAYMENT_METHOD_ERROR' ? 'The payment was declined. Try another card or pay by bank.' : 'The payment didn’t go through. Nothing was charged. Try again in a minute.');
}
function payInfo(p) {
  if (!p) return null;
  const card = (p.card_details && p.card_details.card) || {};
  const bank = (p.bank_account_details) || {};
  return {
    id: p.id, status: p.status, amount: (p.amount_money && p.amount_money.amount) || 0, ref: p.reference_id || '',
    src: p.source_type || '', risk: (p.risk_evaluation && p.risk_evaluation.risk_level) || '',
    card: card.last_4 ? { brand: card.card_brand || '', last4: card.last_4, type: card.card_type || '' } : null,
    bank: bank.bank_name || (bank.ach_details && bank.ach_details.account_number_suffix) ? { name: bank.bank_name || '', last4: (bank.ach_details && bank.ach_details.account_number_suffix) || '' } : null,
    refunded: (p.refunded_money && p.refunded_money.amount) || 0,
    at: p.created_at || '',
  };
}

async function findPayment(ctx, orderId) {
  const since = new Date(Date.now() - 14 * 864e5).toISOString();
  let cursor = '', found = null;
  for (let page = 0; page < 3 && !found; page++) {
    const q = '?location_id=' + encodeURIComponent(ctx.SQUARE_LOCATION || '') + '&begin_time=' + encodeURIComponent(since) + '&sort_order=DESC&limit=100' + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '');
    const r = await sqCall(ctx, 'GET', '/v2/payments' + q);
    if (r.status >= 300) throw new Fail(502, 'Square didn’t answer. Try again in a minute.');
    found = (r.body.payments || []).filter((p) => p.reference_id === orderId && ['COMPLETED', 'APPROVED', 'PENDING'].indexOf(p.status) > -1 && !((p.refunded_money && p.refunded_money.amount) > 0))[0] || null;
    cursor = r.body.cursor || '';
    if (!cursor) break;
  }
  return found;
}
const UNSURE = 'We couldn’t confirm the payment. Please don’t pay again yet. Check My orders in a minute, or call us.';

/* ---------- Shippo ---------- */
function shCall(ctx, method, path, body) {
  if (!ctx.SHIPPO_TOKEN) throw new Fail(503, 'Shipping isn’t set up yet.');
  return request(method, 'https://api.goshippo.com' + path, { Authorization: 'ShippoToken ' + ctx.SHIPPO_TOKEN }, body);
}
function parcel(ctx, qty) {
  const m = /^(\d+(?:\.\d+)?)x(\d+(?:\.\d+)?)x(\d+(?:\.\d+)?),(\d+(?:\.\d+)?),(\d+(?:\.\d+)?)$/.exec(String(ctx.PARCEL || '').replace(/\s/g, ''));
  const d = m ? m.slice(1).map(Number) : [9, 6, 3, 8, 3];
  const n = Math.max(1, Math.min(200, Math.round(Number(qty) || 1)));
  // more screens, a deeper box: add an inch of height for every 5 screens past the first 5
  const h = d[2] + Math.max(0, Math.ceil((n - 5) / 5));
  return { length: String(d[0]), width: String(d[1]), height: String(h), distance_unit: 'in', weight: String(d[3] + d[4] * n), mass_unit: 'oz' };
}
function cleanTo(t) {
  t = t || {};
  const to = {
    name: str(t.name, 60), company: str(t.company, 60), street1: str(t.street1, 80), street2: str(t.street2, 60),
    city: str(t.city, 50), state: str(t.state, 2).toUpperCase(), zip: str(t.zip, 10), country: 'US', phone: str(t.phone, 20).replace(/[^\d+]/g, ''),
  };
  if (!to.name || !to.street1 || !to.city) throw new Fail(400, 'Fill in the name, street and city.');
  if (!/^[A-Z]{2}$/.test(to.state)) throw new Fail(400, 'Use the 2-letter state, like TX.');
  if (!/^\d{5}(-\d{4})?$/.test(to.zip)) throw new Fail(400, 'Use a 5-digit ZIP code.');
  return to;
}
async function shipment(ctx, to, qty) {
  const from = Object.assign({}, FROM, ctx.FROM_EMAIL ? { email: str(ctx.FROM_EMAIL, 80) } : {});
  const r = await shCall(ctx, 'POST', '/shipments/', { address_from: from, address_to: Object.assign({ validate: true }, to), parcels: [parcel(ctx, qty)], async: false });
  if (r.status >= 300) throw new Fail(502, 'Couldn’t get shipping prices right now. Try again in a minute.');
  const v = r.body.address_to && r.body.address_to.validation_results;
  if (v && v.is_valid === false) throw new Fail(400, 'The carrier couldn’t find that address. Check the street, apartment or suite, and ZIP.');
  return r.body;
}
function rateList(sh, handlingCents) {
  const best = {};
  (sh.rates || []).forEach((r) => {
    const svc = r.servicelevel && r.servicelevel.token;
    const c = cents(r.amount);
    if (!svc || !(c > 0) || r.currency !== 'USD') return;
    if (!best[svc] || c < best[svc].cost) best[svc] = { svc: svc, carrier: str(r.provider, 30), name: str(r.servicelevel.name, 60), days: Number(r.estimated_days) || null, cost: c, rate: r.object_id };
  });
  return Object.keys(best).map((k) => best[k]).sort((a, b) => a.cost - b.cost).slice(0, 8)
    .map((r) => Object.assign(r, { price: r.cost + handlingCents }));
}

/* ---------- the function ---------- */
exports.handler = async function (context, event, callback) {
  const res = new Twilio.Response();
  const origin = (event.request && event.request.headers && (event.request.headers.origin || event.request.headers.Origin)) || '';
  const allowed = ORIGINS.concat(String(context.ORIGINS || '').split(',').map((x) => x.trim()).filter((x) => /^https:\/\//.test(x)));
  res.appendHeader('Access-Control-Allow-Origin', allowed.indexOf(origin) > -1 ? origin : ORIGINS[0]);
  res.appendHeader('Vary', 'Origin');
  res.appendHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.appendHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.appendHeader('Content-Type', 'application/json');
  res.appendHeader('Cache-Control', 'no-store');
  const reply = (code, obj) => { res.setStatusCode(code); res.setBody(obj); return callback(null, res); };

  try {
    const user = await checkToken(event.token, context.FIREBASE_PROJECT || 'ifixphones-ca10e');
    const owner = isOwner(user, context);
    const ac = str(event.ac, 4000) || null;
    let data = {};
    try { data = JSON.parse(String(event.data || '{}')); } catch (e) { throw new Fail(400, 'Bad request.'); }
    const pub = (await fsGet(context, 'public/wscatalog', null, ac)) || {};
    const set = pub.set || {};

    /* live shipping options for an address */
    if (event.action === 'rates') {
      if (!owner) {
        const me = await fsGet(context, 'wholesalers/' + encodeURIComponent(user.sub), event.token, ac);
        if (!me || me.status !== 'approved') throw new Fail(403, 'Your account isn’t approved yet.');
        if (set.shipOn !== true) throw new Fail(403, 'Shipping isn’t available right now. Choose pickup.');
      }
      const to = cleanTo(data.to);
      const sh = await shipment(context, to, data.qty);
      const list = rateList(sh, cents(Math.max(0, Math.min(50, Number(set.handling) || 0))));
      if (!list.length) throw new Fail(502, 'No shipping options for that address. Choose pickup or call us.');
      return reply(200, { rates: list.map((r) => ({ svc: r.svc, carrier: r.carrier, name: r.name, days: r.days, price: r.price / 100, cost: owner ? r.cost / 100 : undefined })) });
    }

    /* a shop pays for its own confirmed order */
    if (event.action === 'pay') {
      if (set.payOn !== true) throw new Fail(403, 'Online payment is off right now. Pay at pickup or call us.');
      const orderId = str(data.orderId, 40);
      const method = 'card';
      const source = str(data.source, 300);
      if (data.method !== 'card' || !/^[A-Za-z0-9]{10,40}$/.test(orderId) || !source) throw new Fail(400, 'Bad request.');
      const o = await fsGet(context, 'wsorders/' + orderId, event.token, ac); // the rules only let a shop read its own orders
      if (!o || o.uid !== user.sub) throw new Fail(404, 'We couldn’t find that order.');
      if (o.payClaim || o.paid) throw new Fail(409, 'This order is already paid. Reload the page.');
      if (o.status !== 'confirmed' && o.status !== 'ready') throw new Fail(409, 'We need to confirm this order before you pay.');
      const f = o.final || {};
      const amount = cents(f.cardDue);
      if (!Number.isFinite(amount) || !(amount > 0) || amount > 5000000) throw new Fail(409, 'Nothing to pay online on this order. Call us if that looks wrong.');
      // One try at a time: the database refuses a second lock within 90 seconds.
      const lock = await fsSetPayLock(context, orderId, Date.now(), event.token, ac);
      if (lock.status !== 200) throw new Fail(409, 'A payment for this order is already going through. Wait a minute, then check My orders.');
      const unlock = () => fsSetPayLock(context, orderId, 0, event.token, ac).catch(() => {});
      // Already paid, but the reply got lost? Use that payment instead of charging again.
      const earlier = await findPayment(context, orderId);
      if (earlier) {
        const w0 = await fsSetPayClaim(context, orderId, { id: earlier.id, m: method, at: Date.now() }, event.token, ac);
        return reply(200, { paymentId: earlier.id, status: earlier.status, amount: ((earlier.amount_money && earlier.amount_money.amount) || 0) / 100, saved: w0.status === 200, earlier: true });
      }
      const key = (orderId + '-c-' + crypto.createHash('sha256').update(source).digest('hex')).slice(0, 45);
      const body = {
        idempotency_key: key, source_id: source, amount_money: { amount: amount, currency: 'USD' },
        location_id: context.SQUARE_LOCATION, reference_id: orderId, autocomplete: true,
        note: str('iFixPhones wholesale order ' + (o.code || '') + ' · ' + (o.shop || ''), 500),
      };
      if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(o.email || '')) body.buyer_email_address = o.email;
      let r;
      try { r = await sqCall(context, 'POST', '/v2/payments', body); } catch (e) { return reply(504, { error: UNSURE, unsure: true }); }
      const p = r.body && r.body.payment;
      if (r.status >= 500) return reply(504, { error: UNSURE, unsure: true });
      if (r.status >= 300 || !p || p.status === 'FAILED' || p.status === 'CANCELED') { await unlock(); return reply(402, { error: sqError(r) }); }
      const claim = { id: p.id, m: method, at: Date.now() };
      let saved = false;
      try { saved = (await fsSetPayClaim(context, orderId, claim, event.token, ac)).status === 200; } catch (e) {}
      return reply(200, { paymentId: p.id, status: p.status, amount: amount / 100, saved: saved });
    }

    /* everything below is for the shop owner only (Tickets) */
    if (!owner) throw new Fail(403, 'Only the shop can do that.');

    if (event.action === 'check') {
      const id = str(data.paymentId, 80);
      if (!/^[A-Za-z0-9]{10,80}$/.test(id)) throw new Fail(400, 'Bad payment ID.');
      const r = await sqCall(context, 'GET', '/v2/payments/' + id);
      if (r.status === 404) return reply(200, { payment: null });
      if (r.status >= 300) throw new Fail(502, 'Square didn’t answer. Try again in a minute.');
      return reply(200, { payment: payInfo(r.body.payment) });
    }

    if (event.action === 'find') {
      const orderId = str(data.orderId, 40);
      if (!/^[A-Za-z0-9]{10,40}$/.test(orderId)) throw new Fail(400, 'Bad order ID.');
      return reply(200, { payment: payInfo(await findPayment(context, orderId)) });
    }

    // Label in two quick steps (each well under Twilio's 10-second limit): get the price, then buy that exact rate.
    if (event.action === 'quote') {
      const to = cleanTo(data.to);
      const sh = await shipment(context, to, data.qty);
      const list = rateList(sh, 0);
      const pick = list.filter((r) => r.svc === str(data.svc, 60))[0];
      const out = (r) => ({ id: r.rate, svc: r.svc, carrier: r.carrier, name: r.name, days: r.days, cost: r.cost / 100 });
      return reply(200, { rate: pick ? out(pick) : null, rates: list.map(out) });
    }

    if (event.action === 'buy') {
      const rateId = str(data.rate, 64);
      if (!/^[A-Za-z0-9_-]{10,64}$/.test(rateId)) throw new Fail(400, 'Bad rate.');
      let t;
      try { t = await shCall(context, 'POST', '/transactions/', { rate: rateId, label_file_type: 'PDF_4x6', async: false, metadata: str(data.code, 100) }); }
      catch (e) { return reply(504, { error: 'Shippo didn’t answer in time. Check Shippo → Transactions before buying again, so you don’t pay twice.', unsure: true }); }
      const b = t.body || {};
      if (t.status >= 500) return reply(504, { error: 'Shippo had a problem. Check Shippo → Transactions before buying again.', unsure: true });
      if (t.status >= 300 || b.status !== 'SUCCESS') {
        const m = (b.messages || []).map((x) => x.text).filter(Boolean).join(' ').slice(0, 300);
        throw new Fail(502, 'The label didn’t go through. ' + (m || 'Try again in a minute.'));
      }
      return reply(200, { label: { tx: b.object_id, tracking: b.tracking_number, url: b.label_url, track: b.tracking_url_provider || '', cost: Number(data.cost) || 0 } });
    }

    if (event.action === 'relabel') {
      const tx = str(data.tx, 60);
      if (!/^[a-f0-9]{20,40}$/i.test(tx)) throw new Fail(400, 'Bad label ID.');
      const r = await shCall(context, 'GET', '/transactions/' + tx);
      if (r.status >= 300 || !r.body.label_url) throw new Fail(502, 'Couldn’t get the label again. Try in a minute.');
      return reply(200, { url: r.body.label_url });
    }

    throw new Fail(400, 'Unknown action.');
  } catch (e) {
    if (e instanceof Fail) return reply(e.code, { error: e.message });
    if (event.action === 'pay') return reply(504, { error: UNSURE, unsure: true });
    return reply(500, { error: 'Something went wrong. Try again in a minute.' });
  }
};

// Exposed for tests only.
exports._t = { parcel, cleanTo, rateList, payInfo, fsMap, sqError };
