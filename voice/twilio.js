// The Twilio side: request signatures and the TwiML that hands a call to ConversationRelay.
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Twilio's X-Twilio-Signature: HMAC-SHA1 over the URL plus the POST parameters sorted by name. */
export function signature(authToken, url, params = {}) {
  const data = url + Object.keys(params).sort().map((k) => k + params[k]).join('');
  return createHmac('sha1', authToken).update(Buffer.from(data, 'utf-8')).digest('base64');
}

export function validSignature(authToken, header, urls, params = {}) {
  if (!authToken || !header) return false;
  const got = Buffer.from(String(header));
  return urls.some((url) => {
    const want = Buffer.from(signature(authToken, url, params));
    return want.length === got.length && timingSafeEqual(want, got);
  });
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c]);

// Words the speech recogniser should expect on this line.
const HINTS = 'OTP,KYC,PAN,UPI,PIN,CVV,Aadhaar,SBI,HDFC,ICICI,Paytm,PhonePe,Google Pay,WhatsApp,Telegram,APK,AnyDesk,TeamViewer,CBI,TRAI,FedEx,customs,digital arrest,KBC,lottery,refund,electricity bill,cybercrime.gov.in,1930';

export const LANGS = { en: 'en-IN', hi: 'hi-IN' };

/**
 * TwiML for an incoming or outgoing call.
 * @param {{wsUrl:string, lang:'en'|'hi', speechTimeout?:number}} o
 */
export function twiml({ wsUrl, lang, speechTimeout = 1500 }) {
  const code = LANGS[lang] || LANGS.en;
  return `<?xml version="1.0" encoding="UTF-8"?>
<Response>
  <Connect>
    <ConversationRelay url="${esc(wsUrl)}" language="${code}" interruptible="any" interruptSensitivity="medium" ignoreBackchannel="true" dtmfDetection="true" speechTimeout="${Number(speechTimeout) || 1500}" hints="${esc(HINTS)}">
      <Language code="${LANGS.en}"/>
      <Language code="${LANGS.hi}"/>
      <Parameter name="lang" value="${lang === 'hi' ? 'hi' : 'en'}"/>
    </ConversationRelay>
  </Connect>
</Response>
`;
}

/** Ask Twilio to ring `to` and run the same conversation. */
export async function placeCall({ accountSid, authToken, from, to, url }) {
  const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(accountSid)}/Calls.json`, {
    method: 'POST',
    headers: {
      authorization: 'Basic ' + Buffer.from(`${accountSid}:${authToken}`).toString('base64'),
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ To: to, From: from, Url: url, Method: 'POST', TimeLimit: '600' }),
    signal: AbortSignal.timeout(10000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error('twilio ' + res.status + ' ' + (data.code || '')), { status: res.status });
  return data.sid;
}
