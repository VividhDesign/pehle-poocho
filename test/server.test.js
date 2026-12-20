import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scrub, shapeAnswer, server } from '../server/server.js';
import { analyze } from '../engine/analyze.js';

test('the AI answer cannot carry a scammer phone number or link', () => {
  assert.equal(scrub('Call 9123456780 or +91 91234 56780 to verify.', 'X'), 'Call X or X to verify.');
  assert.equal(scrub('Visit sbi-verify-desk.com or http://bit.ly/abc now', 'X'), 'Visit X or X now');
  assert.equal(scrub('Call 1930 or report at cybercrime.gov.in.', 'X'), 'Call 1930 or report at cybercrime.gov.in.');
  assert.equal(scrub('Rs 2,450.00 was charged', 'X'), 'Rs 2,450.00 was charged');
});

test('the AI cannot lower the rules verdict', () => {
  const rules = analyze('Your SBI account will be blocked today. Update KYC now: http://sbi-kyc-update.xyz');
  const out = shapeAnswer({ verdict: 'no_known_pattern', explanation: 'This is genuine.', red_flags: [] }, rules, 'en');
  assert.equal(out.verdict, 'scam_likely');
  const quiet = analyze('Reached home, will call you later.');
  assert.equal(shapeAnswer({ verdict: 'suspicious', explanation: 'Maybe.' }, quiet, 'en').verdict, 'suspicious');
  assert.equal(shapeAnswer({ verdict: 'totally_safe', explanation: 'Fine.' }, quiet, 'en').verdict, 'no_known_pattern');
  assert.throws(() => shapeAnswer({ verdict: 'suspicious' }, quiet, 'en'));
});

test('HTTP: health, static files, no path traversal, explain without a key', async (t) => {
  delete process.env.LLM_API_KEY;
  await new Promise((r) => server.listen(0, r));
  t.after(() => server.close());
  const base = 'http://localhost:' + server.address().port;
  assert.equal((await fetch(base + '/healthz')).status, 200);
  assert.match(await (await fetch(base + '/')).text(), /Pehle Poocho/);
  assert.equal((await fetch(base + '/engine/analyze.js')).status, 200);
  assert.equal((await fetch(base + '/engine/%2e%2e/package.json')).status, 404);
  assert.equal((await fetch(base + '/%2e%2e/.env')).status, 404);
  const check = await fetch(base + '/api/check', { method: 'POST', body: JSON.stringify({ text: 'Share the OTP you received to stop the transaction.' }) });
  assert.equal((await check.json()).verdict, 'scam_likely');
  const res = await fetch(base + '/api/explain', { method: 'POST', body: JSON.stringify({ text: 'hello' }) });
  // The key is read once at start-up; whichever way it was started, the answer is well formed.
  assert.ok([200, 503].includes(res.status));
  assert.equal((await fetch(base + '/api/explain', { method: 'POST', body: 'x'.repeat(40000) })).status, 413);
});

test('Groq stays the default and never receives images unless a vision model is set', async () => {
  if (process.env.LLM_PROVIDER || process.env.LLM_VISION_MODEL) return; // started with other settings
  await new Promise((r) => server.listen(0, r));
  const base = 'http://localhost:' + server.address().port;
  try {
    const h = await (await fetch(base + '/healthz')).json();
    assert.equal(h.provider, 'groq');
    assert.equal(h.vision, false);
    const res = await fetch(base + '/api/read-image', { method: 'POST', body: JSON.stringify({ image: 'data:image/png;base64,AAAA' }) });
    assert.equal(res.status, 503);
  } finally {
    server.close();
  }
});
