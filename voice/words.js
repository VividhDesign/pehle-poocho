// What the phone line hears and says, in English and Hindi.
// Spoken text avoids digits that a voice would misread: 1930 is said digit by digit.

const B = '(?<![\\p{L}\\p{M}\\p{N}])';
const E = '(?![\\p{L}\\p{M}\\p{N}])';
const words = (...alts) => new RegExp(B + '(?:' + alts.join('|') + ')' + E, 'iu');

/** Turn a speech transcript back into something closer to the written message. */
export function heard(raw) {
  return String(raw || '')
    .replace(/[०-९]/g, (d) => String(d.charCodeAt(0) - 0x966))
    .replace(/\s+(?:dot|डॉट|डोट)\s+(?=[\p{L}\p{N}])/giu, '.') // "sbi dot co dot in" -> "sbi.co.in"
    .replace(/\s+(?:dash|hyphen|डैश)\s+(?=[\p{L}\p{N}])/giu, '-')
    .replace(/\s*(?:at the rate(?: of)?|एट द रेट)\s*/giu, '@')
    .replace(/(?<!\p{L})(?:[A-Z]\.? ){1,5}[A-Z](?!\p{L})/gu, (m) => m.replace(/[.\s]/g, '')) // "O T P" -> "OTP"
    .replace(/\s+/g, ' ')
    .trim();
}

// Short requests the caller can make by voice. Each is tried only on a short utterance,
// so a long message that happens to contain "again" or "Hindi" is still checked as a message.
const INTENTS = [
  ['bye', words('bye', 'good ?bye', "that'?s all", 'nothing else', 'बाय', 'अलविदा', 'बस इतना ही', 'बस इतना', 'bas itna')],
  ['new', words('new message', 'another message', 'next message', 'one more message', 'check another', 'नया मैसेज', 'दूसरा मैसेज', 'अगला मैसेज', 'naya message', 'dusra message', 'start over', 'फिर से शुरू')],
  ['hindi', words('hindi', 'हिंदी', 'हिन्दी')],
  ['english', words('english', 'इंग्लिश', 'अंग्रेज़ी', 'अंग्रेजी')],
  [
    'lost',
    words(
      'i (?:have )?already (?:paid|sent|transferred|shared|gave|told)',
      'i (?:have )?(?:lost|paid them|paid him|paid her|gave (?:them|him|her) (?:the |my )?(?:otp|pin))',
      'i shared (?:the |my )?(?:otp|pin|card|password)',
      'money (?:is |was |got |has been )?(?:gone|deducted|debited|stolen)',
      '(?:मैंने|हमने|maine|humne)(?: [\\p{L}\\p{M}]+){0,4} (?:भेज दिए|भेज दिया|दे दिया|दे दी|बता दिया|बता दी|पे कर दिया|bhej diye|bhej diya|de diya|de di|bata diya|bata di)',
      '(?:मेरे|mere) (?:पैसे|paise) (?:कट गए|चले गए|कट|गए|kat gaye|chale gaye)',
      'ठगी हो गई', 'fraud ho gaya', 'फ्रॉड हो गया',
    ),
  ],
  ['steps', words('what (?:should|do|can) i do', 'what now', 'what to do', 'what should i do now', 'अब क्या (?:करूँ|करूं|करें|करना है)', 'क्या करना चाहिए', 'ab kya kar(?:u|un|en|na hai)')],
  ['repeat', words('repeat', 'say (?:it|that) again', 'once more', 'come again', 'दोबारा', 'फिर से बोलिए', 'फिर से बताइए', 'dobara', 'phir se')],
  ['help', words('help', 'how does this work', 'what is this', 'मदद', 'यह क्या है')],
];

/** The caller's request, or null if the utterance should be checked as message text. */
export function intentOf(text) {
  const t = text.toLowerCase().replace(/[.,!?।]+/g, ' ').trim();
  if (t.split(/\s+/).length > 9) return null;
  for (const [name, re] of INTENTS) if (re.test(t)) return name;
  return null;
}

export const DIGITS = { 1: 'hindi', 2: 'english', 9: 'steps', 0: 'repeat', '*': 'new', '#': 'bye' };

const ONE_NINE_THREE_ZERO = { en: 'one nine three zero', hi: 'एक नौ तीन शून्य, यानी उन्नीस सौ तीस' };
const PORTAL = { en: 'cybercrime dot gov dot in', hi: 'साइबरक्राइम डॉट जी ओ वी डॉट इन' };

export const SAY = {
  greeting: {
    en: "Hello, this is Pehle Poocho, the scam check line. Got a message or a call that worries you? Read the message out to me, or tell me what it said, and I'll tell you if it looks like a scam.",
    hi: 'नमस्ते, यह पहले पूछो है, ठगी की जाँच वाली लाइन। कोई मैसेज या कॉल आया है जिस पर शक है? वह मैसेज पढ़कर सुनाइए, या बताइए उसमें क्या कहा गया, और आपको पता चलेगा कि यह ठगी तो नहीं।',
  },
  otherLanguage: { en: 'For English, press 2.', hi: 'हिंदी के लिए 1 दबाएँ।' },
  switched: { en: 'Okay, English from now on. Read out the message.', hi: 'ठीक है, अब हिंदी में बात करेंगे। मैसेज पढ़कर सुनाइए।' },
  verdict: {
    scam_likely: { en: 'This looks like a scam.', hi: 'यह ठगी लगती है।' },
    suspicious: { en: 'This looks suspicious. Please be careful.', hi: 'यह संदिग्ध है। सावधान रहिए।' },
    no_known_pattern: {
      en: 'I did not find a known scam trick in this. That does not mean it is safe.',
      hi: 'इसमें ठगी का कोई जाना-पहचाना तरीका नहीं मिला। इसका मतलब यह नहीं कि यह सुरक्षित है।',
    },
  },
  raised: { en: 'Looking at the whole message, though, it does seem suspicious.', hi: 'पर पूरा मैसेज देखने पर यह संदिग्ध लगता है।' },
  trick: { en: (n) => `It matches a known trick: ${n}.`, hi: (n) => `यह एक जाना-पहचाना तरीका है: ${n}।` },
  gaveAway: { en: (q) => `These words gave it away: ${q}.`, hi: (q) => `इन शब्दों से पता चला: ${q}।` },
  signs: { en: (q) => `Warning signs: ${q}.`, hi: (q) => `खतरे के संकेत: ${q}।` },
  watch: { en: (q) => `Still, be careful with these words: ${q}.`, hi: (q) => `फिर भी, इन शब्दों पर ध्यान दें: ${q}।` },
  steps: {
    en: `What to do now. Do not pay, do not open any link, and do not share any OTP, PIN or card number. Do not call back the number in the message. If you have already paid or shared details, call ${ONE_NINE_THREE_ZERO.en} right away. That is the national cyber crime helpline. You can also report it at ${PORTAL.en}.`,
    hi: `अब क्या करें। पैसे न भेजें, कोई लिंक न खोलें, और कोई भी ओटीपी, पिन या कार्ड नंबर न बताएँ। मैसेज में दिए नंबर पर वापस कॉल न करें। अगर पैसे भेज दिए हैं या जानकारी दे दी है, तो तुरंत ${ONE_NINE_THREE_ZERO.hi} पर कॉल करें। यह साइबर अपराध की राष्ट्रीय हेल्पलाइन है। आप ${PORTAL.hi} पर शिकायत भी कर सकते हैं।`,
  },
  stepsQuiet: {
    en: `If it asks for money, an OTP or a PIN, or rushes you, ask someone you trust before doing anything. If you have already lost money, call ${ONE_NINE_THREE_ZERO.en}.`,
    hi: `अगर इसमें पैसे, ओटीपी या पिन माँगा जा रहा है, या जल्दबाज़ी करवाई जा रही है, तो कुछ भी करने से पहले किसी भरोसेमंद व्यक्ति से पूछें। अगर पैसे जा चुके हैं, तो ${ONE_NINE_THREE_ZERO.hi} पर कॉल करें।`,
  },
  lost: {
    en: `If you have lost money or shared an OTP or PIN, do three things now. One: call ${ONE_NINE_THREE_ZERO.en} right away. The sooner you call, the better the chance the money can be stopped. Two: call your bank on the number printed on your card or passbook, and block your card or UPI. Three: file a complaint at ${PORTAL.en}. Keep screenshots of the message and the payment.`,
    hi: `अगर पैसे चले गए हैं या ओटीपी या पिन बता दिया है, तो अभी तीन काम करें। पहला: तुरंत ${ONE_NINE_THREE_ZERO.hi} पर कॉल करें। जितनी जल्दी कॉल करेंगे, पैसा रोके जाने की उतनी ज़्यादा संभावना है। दूसरा: अपने कार्ड या पासबुक पर छपे नंबर से बैंक को कॉल करके कार्ड या यूपीआई बंद करवाएँ। तीसरा: ${PORTAL.hi} पर शिकायत दर्ज करें। मैसेज और पेमेंट के स्क्रीनशॉट संभालकर रखें।`,
  },
  inPlainWords: { en: 'In simple words: ', hi: 'आसान शब्दों में: ' },
  noChange: { en: "Thanks. That doesn't change my answer.", hi: 'धन्यवाद। इससे जवाब नहीं बदलता।' },
  next: {
    en: 'To hear what to do again, press 9. To check another message, press star, or say new message.',
    hi: 'क्या करें, यह दोबारा सुनने के लिए 9 दबाएँ। दूसरा मैसेज जाँचने के लिए स्टार दबाएँ, या बोलें नया मैसेज।',
  },
  cleared: { en: 'Okay. Read out the next message.', hi: 'ठीक है। अब अगला मैसेज पढ़कर सुनाइए।' },
  nothingYet: { en: "I haven't heard a message yet. Please read it out to me.", hi: 'अभी तक कोई मैसेज नहीं सुना। कृपया मैसेज पढ़कर सुनाइए।' },
  sorry: { en: "Sorry, I didn't catch that. Please read the message out again.", hi: 'माफ़ कीजिए, ठीक से सुनाई नहीं दिया। मैसेज दोबारा पढ़कर सुनाइए।' },
  help: {
    en: "Read out a message you got, or describe a call. You'll hear if it looks like a scam, which words gave it away, and what to do. Press 1 for Hindi, 2 for English.",
    hi: 'जो मैसेज आया है उसे पढ़कर सुनाइए, या कॉल के बारे में बताइए। आपको पता चलेगा कि यह ठगी तो नहीं, किन शब्दों से पता चला, और अब क्या करना है। हिंदी के लिए 1, अंग्रेज़ी के लिए 2 दबाएँ।',
  },
  nudge: { en: 'Are you still there? Read out the message whenever you are ready.', hi: 'क्या आप लाइन पर हैं? जब तैयार हों, मैसेज पढ़कर सुनाइए।' },
  bye: { en: 'Thank you for checking first. Stay safe. Goodbye.', hi: 'पहले पूछने के लिए धन्यवाद। सुरक्षित रहिए। नमस्ते।' },
};

const clean = (s, lang) =>
  String(s)
    .replace(/["“”]/g, '')
    .replace(/\s*\/\s*/g, lang === 'hi' ? ' या ' : ' or ')
    .replace(/\s*\(\s*/g, ', ')
    .replace(/\s*\)\s*/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

const LINKISH = /https?:|www\.|\.[a-z]{2,6}(?:\/|$|\s)|\d{6,}/i;

/** Up to `n` short quotes from the message that the engine matched, most important first. */
export function giveaways(a, n = 3) {
  const seen = new Set();
  const out = [];
  for (const e of [...a.patterns.flatMap((p) => p.evidence), ...a.signals.flatMap((s) => s.evidence)]) {
    const q = e.text.replace(/\s+/g, ' ').trim();
    const key = q.toLowerCase();
    if (!q || q.length > 60 || LINKISH.test(q) || seen.has(key)) continue;
    seen.add(key);
    out.push(q);
    if (out.length === n) break;
  }
  return out;
}

/** The deterministic spoken answer for an analysis, as a list of sentences. */
export function verdictReply(a, lang) {
  const out = [SAY.verdict[a.verdict][lang]];
  const top = a.patterns[0];
  if (top) out.push(SAY.trick[lang](clean(top.name[lang], lang)));
  const quotes = giveaways(a);
  if (quotes.length) out.push((a.verdict === 'no_known_pattern' ? SAY.watch : SAY.gaveAway)[lang](quotes.join('; ')));
  else {
    const labels = a.signals.filter((s) => s.id !== 'hidden_chars').slice(0, 3).map((s) => s.label[lang]);
    if (labels.length) out.push(SAY.signs[lang](labels.join('; ')));
  }
  out.push(a.verdict === 'no_known_pattern' ? SAY.stepsQuiet[lang] : SAY.steps[lang]);
  return out;
}

/** What makes two analyses "the same answer" for the caller. */
export function findingsKey(a) {
  return [a.verdict, ...a.patterns.map((p) => p.id), ...a.signals.map((s) => s.id)].join(',');
}
