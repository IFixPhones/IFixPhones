// iFixPhones: sends a text from the shop number, checks delivery, and fetches customer replies.
// Only someone signed in to the shop app with an allowed email can use it.
// Settings (Environment Variables): MESSAGING_SERVICE_SID, SHOP_EMAILS, FIREBASE_PROJECT
const crypto = require('crypto');
const https = require('https');

const CERTS_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
let certCache = { at: 0, certs: null };
let numCache = { at: 0, nums: null };

function getJSON(url) {
  return new Promise((resolve, reject) => {
    https.get(url, (r) => {
      let d = '';
      r.on('data', (c) => { d += c; });
      r.on('end', () => { try { resolve(JSON.parse(d)); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}
async function googleCerts() {
  if (certCache.certs && Date.now() - certCache.at < 3600 * 1000) return certCache.certs;
  const c = await getJSON(CERTS_URL);
  certCache = { at: Date.now(), certs: c };
  return c;
}
// The shop's phone numbers in the Messaging Service (texts sent TO these are customer replies).
async function shopNumbers(client, serviceSid) {
  if (numCache.nums && Date.now() - numCache.at < 3600 * 1000) return numCache.nums;
  const list = await client.messaging.v1.services(serviceSid).phoneNumbers.list({ limit: 20 });
  numCache = { at: Date.now(), nums: list.map((p) => p.phoneNumber) };
  return numCache.nums;
}
function b64url(s) { return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64'); }

// Checks the Firebase sign-in token the shop app sends.
async function checkToken(token, projectId) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('missing token');
  const head = JSON.parse(b64url(parts[0]).toString('utf8'));
  const p = JSON.parse(b64url(parts[1]).toString('utf8'));
  if (head.alg !== 'RS256' || !head.kid) throw new Error('bad token');
  const certs = await googleCerts();
  const pem = certs[head.kid];
  if (!pem) throw new Error('unknown key');
  const v = crypto.createVerify('RSA-SHA256');
  v.update(parts[0] + '.' + parts[1]);
  if (!v.verify(crypto.createPublicKey(pem), b64url(parts[2]))) throw new Error('bad signature');
  const now = Math.floor(Date.now() / 1000);
  if (p.aud !== projectId || p.iss !== 'https://securetoken.google.com/' + projectId) throw new Error('wrong project');
  if (!(p.exp > now) || !(p.iat <= now + 300) || !p.sub) throw new Error('expired');
  return p;
}

exports.handler = async function (context, event, callback) {
  const res = new Twilio.Response();
  res.appendHeader('Access-Control-Allow-Origin', '*');
  res.appendHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.appendHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.appendHeader('Content-Type', 'application/json');
  const reply = (code, obj) => { res.setStatusCode(code); res.setBody(obj); return callback(null, res); };

  let user;
  try {
    user = await checkToken(event.token, context.FIREBASE_PROJECT || 'ifixphones-ca10e');
  } catch (e) {
    return reply(401, { error: 'Sign in to the shop app again.' });
  }
  const allowed = String(context.SHOP_EMAILS || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  if (!user.email || user.email_verified !== true || allowed.indexOf(String(user.email).toLowerCase()) < 0) {
    return reply(403, { error: 'This account isn’t allowed to send texts.' });
  }

  const client = context.getTwilioClient();
  try {
    if (event.action === 'status') {
      const sids = String(event.sids || '').split(',').filter((s) => /^(SM|MM)[0-9a-f]{32}$/.test(s)).slice(0, 20);
      const out = {};
      for (const sid of sids) {
        try {
          const m = await client.messages(sid).fetch();
          out[sid] = { status: m.status, errorCode: m.errorCode || null };
        } catch (e) {
          out[sid] = { status: 'unknown' };
        }
      }
      return reply(200, { statuses: out });
    }
    if (event.action === 'inbox') {
      const since = Math.max(Date.now() - 30 * 86400 * 1000, Number(event.since) || 0);
      const nums = await shopNumbers(client, context.MESSAGING_SERVICE_SID);
      const out = [];
      for (const n of nums) {
        const list = await client.messages.list({ to: n, dateSentAfter: new Date(since), limit: 200 });
        list.forEach((m) => {
          if (m.direction !== 'inbound') return;
          const at = m.dateSent || m.dateCreated;
          out.push({ sid: m.sid, from: m.from, body: String(m.body || '').slice(0, 1600), at: at ? new Date(at).getTime() : Date.now(), media: Number(m.numMedia || 0) });
        });
      }
      out.sort((a, b) => b.at - a.at);
      return reply(200, { messages: out.slice(0, 300) });
    }
    const to = String(event.to || '');
    const body = String(event.body || '');
    if (!/^\+1\d{10}$/.test(to)) return reply(400, { error: 'That isn’t a US cell number.' });
    if (!body.trim() || body.length > 1000) return reply(400, { error: 'The text is empty or too long.' });
    const m = await client.messages.create({ to: to, body: body, messagingServiceSid: context.MESSAGING_SERVICE_SID });
    return reply(200, { sid: m.sid, status: m.status });
  } catch (e) {
    return reply(502, { error: 'Twilio said: ' + String(e.message || e).slice(0, 160), code: e.code || null });
  }
};
