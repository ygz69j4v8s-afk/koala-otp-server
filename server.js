const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const SERVER_API_KEY = process.env.SERVER_API_KEY || '';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || 'https://69j4v8s-afk.github.io';

const WA_PHONE_NUMBER_ID = process.env.WA_PHONE_NUMBER_ID || '';
const WA_ACCESS_TOKEN = process.env.WA_ACCESS_TOKEN || '';
const WA_TEMPLATE_NAME = process.env.WA_TEMPLATE_NAME || '';

const TWILIO_ACCOUNT_SID = process.env.TWILIO_ACCOUNT_SID || '';
const TWILIO_AUTH_TOKEN = process.env.TWILIO_AUTH_TOKEN || '';
const TWILIO_FROM = process.env.TWILIO_FROM || '';

const challenges = new Map();

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-API-Key');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

function requireApiKey(req, res, next) {
  if (!SERVER_API_KEY) return next();
  const key = req.header('X-API-Key') || '';
  if (key !== SERVER_API_KEY) return res.status(401).json({ ok: false, error: 'Unauthorized' });
  next();
}

async function sendViaWhatsApp({ e164, code }) {
  if (!WA_PHONE_NUMBER_ID || !WA_ACCESS_TOKEN || !WA_TEMPLATE_NAME) return false;
  const to = e164.replace(/^\+/, '');
  const resp = await fetch(`https://graph.facebook.com/v21.0/${WA_PHONE_NUMBER_ID}/messages`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${WA_ACCESS_TOKEN}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to,
      type: 'template',
      template: {
        name: WA_TEMPLATE_NAME,
        language: { code: 'ar' },
        components: [
          {
            type: 'body',
            parameters: [{ type: 'text', text: code }]
          }
        ]
      }
    })
  });
  if (!resp.ok) throw new Error(`WhatsApp API failed: ${resp.status}`);
  return true;
}

async function sendViaTwilio({ e164, code }) {
  if (!TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || !TWILIO_FROM) return false;
  const body = new URLSearchParams({
    To: e164,
    From: TWILIO_FROM,
    Body: `رمز التحقق لبطاقة KOALA MATCHA هو: ${code}`
  });
  const auth = Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString('base64');
  const resp = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${TWILIO_ACCOUNT_SID}/Messages.json`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body
  });
  if (!resp.ok) throw new Error(`Twilio API failed: ${resp.status}`);
  return true;
}

app.post('/api/send-otp', requireApiKey, async (req, res) => {
  try {
    const { phone, e164 } = req.body || {};
    if (!phone || !e164) return res.status(400).json({ ok: false, error: 'Missing phone' });

    const code = String(crypto.randomInt(100000, 999999));
    const challengeId = crypto.randomUUID();
    const expiresAt = Date.now() + 5 * 60 * 1000;

    let sent = false;
    if (await sendViaWhatsApp({ e164, code })) sent = true;
    else if (await sendViaTwilio({ e164, code })) sent = true;

    if (!sent) {
      return res.status(503).json({ ok: false, error: 'No SMS/WhatsApp provider configured on server' });
    }

    challenges.set(challengeId, { phone, code, expiresAt });
    return res.json({ ok: true, challengeId, expiresAt });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ ok: false, error: 'Failed to send OTP' });
  }
});

app.post('/api/verify-otp', requireApiKey, (req, res) => {
  const { phone, challengeId, code } = req.body || {};
  const item = challenges.get(challengeId);
  if (!item || item.phone !== phone || Date.now() > item.expiresAt) {
    return res.status(400).json({ ok: false, error: 'Expired or invalid challenge' });
  }
  if (String(code).trim() !== item.code) {
    return res.status(400).json({ ok: false, error: 'Invalid code' });
  }
  challenges.delete(challengeId);
  return res.json({ ok: true, verifiedByServer: true });
});

app.listen(PORT, () => {
  console.log(`OTP server running on port ${PORT}`);
});
