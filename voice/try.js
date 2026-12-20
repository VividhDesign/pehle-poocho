// Talk to the phone line without a phone: pretend to be Twilio ConversationRelay.
//   npm run start:voice          (in one terminal)
//   node voice/try.js [hi|en]    (in another; type what a caller would say, or 1/2/9/0/* for keys)
import readline from 'node:readline';

const lang = process.argv[2] === 'hi' ? 'hi' : 'en';
const url = process.env.RELAY_URL || `ws://localhost:${process.env.PORT || 8788}/relay`;
const ws = new WebSocket(url);
let line = '';

ws.addEventListener('open', () => {
  ws.send(JSON.stringify({ type: 'setup', sessionId: 'VX-local', callSid: 'CA-local', from: '+910000000000', to: '+10000000000', direction: 'inbound', customParameters: { lang } }));
  const rl = readline.createInterface({ input: process.stdin });
  rl.on('line', (text) => {
    const t = text.trim();
    if (!t) return;
    if (/^[0-9*#]$/.test(t)) ws.send(JSON.stringify({ type: 'dtmf', digit: t }));
    else ws.send(JSON.stringify({ type: 'prompt', voicePrompt: t, lang: lang === 'hi' ? 'hi-IN' : 'en-IN', last: true }));
  });
  rl.on('close', () => ws.close());
});

ws.addEventListener('message', (e) => {
  const m = JSON.parse(e.data);
  if (m.type === 'text') {
    line += m.token;
    if (m.last) {
      console.log('\n📞 ' + line.trim() + '\n');
      line = '';
    }
  } else console.log('[' + m.type + '] ' + JSON.stringify(m));
});
ws.addEventListener('close', () => process.exit(0));
ws.addEventListener('error', () => {
  console.error('Could not connect to ' + url + '. Start the line first: npm run start:voice');
  process.exit(1);
});
