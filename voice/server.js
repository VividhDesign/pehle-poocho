// Pehle Poocho phone line: Twilio calls POST /voice, gets TwiML that connects the call to
// ConversationRelay, and ConversationRelay talks to this server over a WebSocket at /relay.
// Optional: POST /call asks Twilio to ring a phone (for demos and judges), behind a passcode.
//
// Env: PORT, PUBLIC_URL (https://your-host), TWILIO_AUTH_TOKEN (turns on signature checks),
// TWILIO_ACCOUNT_SID + TWILIO_NUMBER + CALL_PASSCODE (turn on /call), LINE_NUMBER (shown on /),
// LLM_API_KEY / LLM_BASE_URL / LLM_MODEL (spoken AI explanation; rules-only without a key),
// KEEP_AWAKE_FROM + KEEP_AWAKE_UNTIL (stay awake on Render's free plan between two dates, see keepawake.js).
import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { accept, refuse } from './ws.js';
import { createSession } from './session.js';
import { twiml, validSignature, placeCall } from './twilio.js';
import { makeExplainer } from './llm.js';
import { startKeepAwake } from './keepawake.js';
import { ENGINE_VERSION } from '../engine/analyze.js';

const MAX_BODY = 16 * 1024;

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('too large'), { code: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const sameSecret = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

const page = (title, body) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>body{font:17px/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}input,select,button{font:inherit;padding:.4rem;margin:.2rem 0}label{display:block;margin-top:.6rem}</style>
<h1>${esc(title)}</h1>${body}`;

export function createVoiceServer(cfg = {}) {
  const {
    publicUrl = '',
    authToken = '',
    accountSid = '',
    callerId = '',
    callPasscode = '',
    lineNumber = '',
    allowedPrefixes = ['+91', '+1'],
    explain = null,
    maxSessions = 20,
    speechTimeout = 1500,
    sessionOptions = {},
    log = (event, data) => console.log(JSON.stringify({ t: new Date().toISOString(), event, ...data })),
  } = cfg;
  let live = 0;
  const callLog = []; // [time, number] of recent outbound calls, for rate limits

  const base = (req) =>
    publicUrl ? publicUrl.replace(/\/$/, '') : `${req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${req.headers.host}`;
  const wsBase = (req) => base(req).replace(/^http/, 'ws');
  const canCall = Boolean(accountSid && authToken && callerId && callPasscode);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const send = (code, body, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type + '; charset=utf-8', 'cache-control': 'no-store' });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    try {
      if (req.method === 'GET' && url.pathname === '/healthz') {
        return send(200, { ok: true, engineVersion: ENGINE_VERSION, ai: Boolean(explain), signatures: Boolean(authToken), live });
      }
      if (req.method === 'GET' && url.pathname === '/') {
        const call = lineNumber ? `<p>Call <a href="tel:${esc(lineNumber)}"><b>${esc(lineNumber)}</b></a> and read out the message.</p>` : '';
        return send(
          200,
          page(
            'Pehle Poocho phone line',
            `<p>A phone line that tells you, in Hindi or English, whether a message looks like a scam, which words gave it away, and what to do (call 1930, report at cybercrime.gov.in).</p>${call}` +
              (canCall ? '<p><a href="/call">Get a call from the line</a></p>' : '') +
              '<p><a href="https://github.com/VividhDesign/pehle-poocho/tree/voice-line">Source</a></p>',
          ),
          'text/html',
        );
      }
      if (req.method === 'POST' && url.pathname === '/voice') {
        const params = Object.fromEntries(new URLSearchParams(await readBody(req)));
        if (authToken && !validSignature(authToken, req.headers['x-twilio-signature'], [base(req) + req.url], params)) {
          log('bad_signature', { path: '/voice' });
          return send(403, { error: 'forbidden' });
        }
        const outbound = String(params.Direction || '').startsWith('outbound');
        const other = String((outbound ? params.To : params.From) || '');
        const asked = url.searchParams.get('lang');
        const lang = asked === 'hi' || asked === 'en' ? asked : other.startsWith('+91') ? 'hi' : 'en';
        return send(200, twiml({ wsUrl: wsBase(req) + '/relay', lang, speechTimeout }), 'text/xml');
      }
      if (url.pathname === '/call') {
        if (!canCall) return send(503, { error: 'outbound calls are not configured' });
        if (req.method === 'GET') {
          return send(
            200,
            page(
              'Get a call from Pehle Poocho',
              `<form method="post"><label>Your phone number, with country code<br><input name="to" placeholder="+91 98xxxxxxxx" required></label>
<label>Language<br><select name="lang"><option value="hi">हिंदी</option><option value="en">English</option></select></label>
<label>Passcode<br><input name="passcode" type="password" required></label><button>Call me</button></form>`,
            ),
            'text/html',
          );
        }
        if (req.method !== 'POST') return send(405, { error: 'method' });
        const raw = await readBody(req);
        const form = String(req.headers['content-type']).includes('json') ? JSON.parse(raw || '{}') : Object.fromEntries(new URLSearchParams(raw));
        if (!sameSecret(form.passcode || '', callPasscode)) return send(403, { error: 'wrong passcode' });
        const to = '+' + String(form.to || '').replace(/\D/g, '');
        if (!/^\+\d{8,15}$/.test(to) || !allowedPrefixes.some((p) => to.startsWith(p))) return send(400, { error: 'number not allowed' });
        const now = Date.now();
        while (callLog.length && now - callLog[0][0] > 3600_000) callLog.shift();
        if (callLog.length >= 20 || callLog.filter(([, n]) => n === to).length >= 3) return send(429, { error: 'too many calls, try later' });
        callLog.push([now, to]);
        const lang = form.lang === 'en' ? 'en' : 'hi';
        await placeCall({ accountSid, authToken, from: callerId, to, url: `${base(req)}/voice?lang=${lang}` });
        log('outbound', { lang });
        return send(200, page('Calling you now', '<p>Pick up and read out the message.</p>'), 'text/html');
      }
      return send(404, { error: 'not found' });
    } catch (e) {
      log('http_error', { message: String(e.message).slice(0, 120) });
      if (!res.headersSent) send(e.code === 413 ? 413 : 500, { error: 'error' });
    }
  });

  server.on('upgrade', (req, socket, head) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path !== '/relay') return refuse(socket, 404);
    if (authToken) {
      const urls = [wsBase(req) + req.url, base(req) + req.url];
      if (!validSignature(authToken, req.headers['x-twilio-signature'], urls)) {
        log('bad_signature', { path });
        return refuse(socket, 403);
      }
    }
    if (live >= maxSessions) return refuse(socket, 503);
    const conn = accept(req, socket, head);
    if (!conn) return;
    live++;
    const id = Math.random().toString(36).slice(2, 8);
    const session = createSession({
      ...sessionOptions,
      send: (m) => conn.send(JSON.stringify(m)),
      explain,
      log: (event, data) => log(event, { id, ...data }),
    });
    let bad = 0;
    conn.on('message', (text) => {
      let msg;
      try {
        msg = JSON.parse(text);
      } catch {
        if (++bad > 10) conn.close(1007);
        return;
      }
      session.handle(msg).catch((e) => log('session_error', { id, message: String(e.message).slice(0, 120) }));
    });
    conn.on('close', () => {
      live--;
      session.close();
    });
  });

  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const env = process.env;
  const explain = makeExplainer({
    baseUrl: env.LLM_BASE_URL || 'https://api.groq.com/openai/v1',
    apiKey: env.LLM_API_KEY || '',
    model: env.LLM_MODEL || 'openai/gpt-oss-120b',
  });
  const server = createVoiceServer({
    publicUrl: env.PUBLIC_URL || (env.RENDER_EXTERNAL_URL ?? ''),
    authToken: env.TWILIO_AUTH_TOKEN || '',
    accountSid: env.TWILIO_ACCOUNT_SID || '',
    callerId: env.TWILIO_NUMBER || '',
    callPasscode: env.CALL_PASSCODE || '',
    lineNumber: env.LINE_NUMBER || env.TWILIO_NUMBER || '',
    allowedPrefixes: (env.CALL_ALLOWED_PREFIXES || '+91,+1').split(',').map((s) => s.trim()).filter(Boolean),
    explain,
  });
  const port = Number(env.PORT) || 8788;
  const publicUrl = (env.PUBLIC_URL || env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
  const awake = startKeepAwake({ url: publicUrl && publicUrl + '/healthz', from: env.KEEP_AWAKE_FROM, until: env.KEEP_AWAKE_UNTIL });
  server.listen(port, () => {
    console.log(
      `Pehle Poocho phone line on http://localhost:${port} (AI explanation ${explain ? 'on' : 'off'}, Twilio signatures ${env.TWILIO_AUTH_TOKEN ? 'checked' : 'NOT checked: set TWILIO_AUTH_TOKEN'})`,
    );
    if (awake) {
      const iso = (t) => (Number.isFinite(t) ? new Date(t).toISOString() : 'now');
      console.log(`Keeping awake from ${iso(awake.window.from)} until ${iso(awake.window.until)}`);
    }
  });
}
