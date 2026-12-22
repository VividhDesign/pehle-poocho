import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { heard, intentOf, verdictReply } from '../voice/words.js';
import { createSession } from '../voice/session.js';
import { twiml, signature, validSignature } from '../voice/twilio.js';
import { forSpeech } from '../voice/llm.js';
import { createVoiceServer } from '../voice/server.js';
import { keepAwakeWindow, startKeepAwake } from '../voice/keepawake.js';
import { analyze } from '../engine/analyze.js';

const SCAM_EN = 'Dear customer your SBI account will be blocked today. Update your K Y C at sbi dot kyc dash update dot com and share the O T P';
const SCAM_HI = 'मैं सीबीआई अधिकारी बोल रहा हूँ, आप डिजिटल अरेस्ट में हैं, किसी को मत बताना';

/** A session wired to an array, with a helper that waits for the next complete answer. */
function harness(opts = {}) {
  const sent = [];
  let waiters = [];
  const session = createSession({
    ...opts,
    send: (m) => {
      sent.push(m);
      if (m.type !== 'text' || m.last) for (const w of waiters.splice(0)) w();
    },
  });
  const said = () => sent.filter((m) => m.type === 'text').map((m) => m.token).join('');
  const turn = async (msg) => {
    const from = sent.length;
    const done = new Promise((r) => waiters.push(r));
    await session.handle(msg);
    await Promise.race([done, new Promise((r) => setTimeout(r, 500))]);
    return sent.slice(from);
  };
  const text = (msgs) => msgs.filter((m) => m.type === 'text').map((m) => m.token).join('');
  return { session, sent, said, turn, text };
}

test('speech transcripts are turned back into message text', () => {
  assert.equal(heard('visit sbi dot kyc dash update dot com'), 'visit sbi.kyc-update.com');
  assert.equal(heard('share the O T P now'), 'share the OTP now');
  assert.equal(heard('mail me at ram at the rate gmail dot com'), 'mail me at ram@gmail.com');
  assert.equal(heard('कोड १२३४ है'), 'कोड 1234 है');
});

test('short requests are understood in English, Hindi and Hinglish', () => {
  assert.equal(intentOf('What should I do?'), 'steps');
  assert.equal(intentOf('अब क्या करूँ'), 'steps');
  assert.equal(intentOf('maine paise bhej diye'), 'lost');
  assert.equal(intentOf('मैंने ओटीपी बता दिया'), 'lost');
  assert.equal(intentOf('new message'), 'new');
  assert.equal(intentOf('Hindi please'), 'hindi');
  assert.equal(intentOf('bye'), 'bye');
  // a long message is always checked, never taken as a request
  assert.equal(intentOf('Your parcel is held, repeat your address and pay the fee now or it will be returned today'), null);
});

test('the spoken verdict names the trick, quotes the words and gives 1930', () => {
  const en = verdictReply(analyze(heard(SCAM_EN)), 'en').join(' ');
  assert.match(en, /looks like a scam/);
  assert.match(en, /KYC/);
  assert.match(en, /gave it away/);
  assert.match(en, /one nine three zero/);
  assert.match(en, /cybercrime dot gov dot in/);
  assert.doesNotMatch(en, /1930|"|\//);
  const hi = verdictReply(analyze(SCAM_HI), 'hi').join(' ');
  assert.match(hi, /ठगी लगती है/);
  assert.match(hi, /एक नौ तीन शून्य/);
  const clean = verdictReply(analyze('are you coming home for dinner'), 'en').join(' ');
  assert.match(clean, /does not mean it is safe/);
});

test('a call: greeting, a scam read out, keys, follow-ups and goodbye', async () => {
  const h = harness();
  const greet = await h.turn({ type: 'setup', callSid: 'CA1', customParameters: { lang: 'en' } });
  assert.match(h.text(greet), /Pehle Poocho/);
  assert.match(h.text(greet), /हिंदी के लिए 1/);
  assert.ok(greet.some((m) => m.lang === 'hi-IN') && greet.some((m) => m.lang === 'en-IN'));

  const r1 = h.text(await h.turn({ type: 'prompt', voicePrompt: SCAM_EN, last: true }));
  assert.match(r1, /looks like a scam/);
  assert.match(r1, /press 9/);

  // partial transcripts are ignored
  assert.equal((await h.turn({ type: 'prompt', voicePrompt: 'hello', last: false })).length, 0);

  assert.match(h.text(await h.turn({ type: 'prompt', voicePrompt: 'repeat that', last: true })), /looks like a scam/);
  assert.match(h.text(await h.turn({ type: 'prompt', voicePrompt: 'I already paid them', last: true })), /call your bank/);
  assert.match(h.text(await h.turn({ type: 'dtmf', digit: '9' })), /What to do now/);

  const sw = await h.turn({ type: 'dtmf', digit: '1' });
  assert.deepEqual(sw[0], { type: 'language', ttsLanguage: 'hi-IN', transcriptionLanguage: 'hi-IN' });
  assert.equal(h.session.lang, 'hi');

  assert.match(h.text(await h.turn({ type: 'dtmf', digit: '*' })), /अगला मैसेज/);
  const r2 = h.text(await h.turn({ type: 'prompt', voicePrompt: SCAM_HI, last: true }));
  assert.match(r2, /डिजिटल अरेस्ट|digital arrest/i);

  await h.turn({ type: 'prompt', voicePrompt: 'bye', last: true });
  assert.match(h.said(), /नमस्ते।\s*$/);
  await new Promise((r) => setTimeout(r, 10));
  h.session.close();
});

test('more of the same message does not repeat the whole answer', async () => {
  const h = harness();
  await h.turn({ type: 'setup', customParameters: { lang: 'en' } });
  await h.turn({ type: 'prompt', voicePrompt: 'This is CBI officer, you are under digital arrest', last: true });
  const more = h.text(await h.turn({ type: 'prompt', voicePrompt: 'it also said have a nice day', last: true }));
  assert.match(more, /doesn't change my answer/);
  h.session.close();
});

test('the AI explanation follows the rules answer and can only raise the verdict', async () => {
  const calls = [];
  const h = harness({
    explain: async (text, rules, lang) => {
      calls.push({ text, verdict: rules.verdict, lang });
      return { verdict: 'scam_likely', explanation: 'They want you to send money to a stranger.' };
    },
  });
  await h.turn({ type: 'setup', customParameters: { lang: 'en' } });
  await h.turn({ type: 'prompt', voicePrompt: 'please send 500 rupees to this number urgently, will explain later', last: true });
  await new Promise((r) => setTimeout(r, 20));
  const all = h.said();
  assert.equal(calls.length, 1);
  assert.match(all, /In simple words: They want you to send money/);
  if (calls[0].verdict === 'no_known_pattern') assert.match(all, /it does seem suspicious/);
  assert.ok(h.sent.filter((m) => m.type === 'text').at(-1).last);
  h.session.close();
});

test('an interruption drops the AI answer that was still coming', async () => {
  let release;
  const h = harness({
    explain: (text, rules, lang, signal) =>
      new Promise((resolve, reject) => {
        release = () => resolve({ verdict: null, explanation: 'LATE ANSWER' });
        signal.addEventListener('abort', () => reject(new Error('aborted')));
      }),
  });
  await h.session.handle({ type: 'setup', customParameters: { lang: 'en' } });
  const pending = h.session.handle({ type: 'prompt', voicePrompt: SCAM_EN, last: true });
  await new Promise((r) => setTimeout(r, 5));
  await h.session.handle({ type: 'interrupt', utteranceUntilInterrupt: 'This looks', durationUntilInterruptMs: 500 });
  release?.();
  await pending;
  assert.doesNotMatch(h.said(), /LATE ANSWER/);
  h.session.close();
});

test('AI text is made safe to speak', () => {
  assert.equal(forSpeech('Call **9876543210** or visit http://x.co now', 'en'), 'Call that number or visit that number now');
  assert.equal(forSpeech('१९३० पर कॉल करें', 'hi'), '1930 पर कॉल करें');
});

test('TwiML hands the call to ConversationRelay', () => {
  const x = twiml({ wsUrl: 'wss://line.example/relay', lang: 'hi' });
  assert.match(x, /<Connect>\s*<ConversationRelay url="wss:\/\/line\.example\/relay" language="hi-IN"/);
  assert.match(x, /dtmfDetection="true"/);
  assert.match(x, /<Language code="en-IN"\/>/);
  assert.match(x, /<Parameter name="lang" value="hi"\/>/);
});

test('Twilio signatures are checked', () => {
  const url = 'https://line.example/voice';
  const params = { From: '+919800000000', CallSid: 'CA1' };
  const sig = signature('token', url, params);
  assert.ok(validSignature('token', sig, [url], params));
  assert.ok(!validSignature('token', sig, [url], { ...params, From: '+10000000000' }));
  assert.ok(!validSignature('other', sig, [url], params));
  assert.ok(!validSignature('token', undefined, [url], params));
});

function listen(server) {
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
}

function upgrade(port, headers = {}) {
  return new Promise((resolve) => {
    const req = http.request({
      port,
      host: '127.0.0.1',
      path: '/relay',
      headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': randomBytes(16).toString('base64'), ...headers },
    });
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve(res.statusCode);
    });
    req.on('response', (res) => resolve(res.statusCode));
    req.end();
  });
}

test('server: health, TwiML and a WebSocket call end to end', async () => {
  const server = createVoiceServer({ log: () => {} });
  const port = await listen(server);
  try {
    const health = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json();
    assert.equal(health.ok, true);

    const res = await fetch(`http://127.0.0.1:${port}/voice`, { method: 'POST', body: new URLSearchParams({ From: '+919800000000', Direction: 'inbound' }) });
    const xml = await res.text();
    assert.match(xml, new RegExp(`url="ws://127\\.0\\.0\\.1:${port}/relay" language="hi-IN"`));

    const ws = new WebSocket(`ws://127.0.0.1:${port}/relay`);
    const answers = [];
    let buf = '';
    let next;
    ws.addEventListener('message', (e) => {
      const m = JSON.parse(e.data);
      if (m.type !== 'text') return;
      buf += m.token;
      if (m.last) {
        answers.push(buf);
        buf = '';
        next?.();
      }
    });
    const waitFor = (n) => new Promise((r) => (answers.length >= n ? r() : (next = () => answers.length >= n && r())));
    await new Promise((r) => ws.addEventListener('open', r));
    ws.send(JSON.stringify({ type: 'setup', callSid: 'CA1', customParameters: { lang: 'en' } }));
    await waitFor(2);
    ws.send(JSON.stringify({ type: 'info', blob: 'x'.repeat(70000) })); // a large frame (64-bit length) is read and ignored
    ws.send('not json');
    ws.send(JSON.stringify({ type: 'prompt', voicePrompt: SCAM_EN, last: true }));
    await waitFor(3);
    assert.match(answers[2], /looks like a scam/);
    ws.close();
  } finally {
    server.close();
  }
});

test('server: with an auth token, unsigned requests are refused', async () => {
  const token = 'test-token';
  const server = createVoiceServer({ authToken: token, publicUrl: 'https://line.example', log: () => {} });
  const port = await listen(server);
  try {
    const body = { From: '+14155550100', Direction: 'inbound' };
    const unsigned = await fetch(`http://127.0.0.1:${port}/voice`, { method: 'POST', body: new URLSearchParams(body) });
    assert.equal(unsigned.status, 403);
    const signed = await fetch(`http://127.0.0.1:${port}/voice`, {
      method: 'POST',
      headers: { 'x-twilio-signature': signature(token, 'https://line.example/voice', body) },
      body: new URLSearchParams(body),
    });
    assert.equal(signed.status, 200);
    assert.match(await signed.text(), /url="wss:\/\/line\.example\/relay" language="en-IN"/);

    assert.equal(await upgrade(port), 403);
    assert.equal(await upgrade(port, { 'x-twilio-signature': signature(token, 'wss://line.example/relay') }), 101);
    assert.equal(await upgrade(port, { 'x-twilio-signature': signature(token, 'https://line.example/relay') }), 101);

    const call = await fetch(`http://127.0.0.1:${port}/call`, { method: 'POST', body: 'to=+919800000000&passcode=x' });
    assert.equal(call.status, 503); // outbound calls need an account SID, number and passcode
  } finally {
    server.close();
  }
});

test('without a lang parameter, the caller\'s number picks the language', async () => {
  for (const [msg, want] of [
    [{ from: '+919812345678', to: '+14155550100', direction: 'inbound' }, 'hi'],
    [{ from: '+14155550123', to: '+14155550100', direction: 'inbound' }, 'en'],
    [{ from: '+14155550100', to: '+919812345678', direction: 'outbound-api' }, 'hi'],
    [{ from: '+919812345678', to: '+14155550100', customParameters: { lang: 'en' } }, 'en'],
  ]) {
    const h = harness();
    await h.turn({ type: 'setup', callSid: 'CA9', ...msg });
    assert.equal(h.session.lang, want, JSON.stringify(msg));
    h.session.close();
  }
});

test('keep-awake pings only inside its window', async () => {
  const day = 86400000;
  const w = keepAwakeWindow('2027-02-04', '2027-02-16');
  assert.equal(w.from, Date.parse('2027-02-04T00:00Z'));
  assert.equal(w.until, Date.parse('2027-02-17T00:00Z'));
  assert.equal(keepAwakeWindow('2027-02-04', ''), null);
  assert.equal(keepAwakeWindow('', 'soon'), null);
  assert.equal(keepAwakeWindow('', '2027-02-16T17:00Z').from, -Infinity);

  let t = Date.parse('2027-02-03T23:00Z');
  const pinged = [];
  const k = startKeepAwake({ url: 'https://line.example/healthz', from: '2027-02-04', until: '2027-02-16', now: () => t, ping: async (u) => pinged.push(u) });
  assert.equal(k.tick(), false);
  t += day;
  assert.equal(k.tick(), true);
  t = Date.parse('2027-02-17T00:00Z');
  assert.equal(k.tick(), false);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(pinged, ['https://line.example/healthz']);
  k.stop();

  const failing = startKeepAwake({ url: 'https://line.example/healthz', until: '2999-01-01', ping: async () => { throw new Error('down'); } });
  assert.equal(failing.tick(), true);
  await new Promise((r) => setImmediate(r));
  failing.stop();
  assert.equal(startKeepAwake({ url: '', until: '2999-01-01' }), null);
  assert.equal(startKeepAwake({ url: 'https://line.example/healthz' }), null);
});
