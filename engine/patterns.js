// Scam pattern library for Indian messages in English, Hindi (Devanagari) and Hinglish.
//
// A *cue* is a regex for one idea ("claims to be police", "asks you to keep it secret").
// A *pattern* is a known scam script: it fires when all cues of one of its rules are found.
// A *signal* is a single cue that is worth showing on its own (a short link, an .apk file).
//
// Matching runs on the user's own text, so every piece of evidence is an exact quote.

// Word boundaries that also work for Devanagari (\b in JS only knows ASCII).
const B = '(?<![\\p{L}\\p{M}\\p{N}_])';
const E = '(?![\\p{L}\\p{M}\\p{N}_])';
// Lets a stem take any ending: "block" -> blocked, blocking; "गिरफ्तार" -> गिरफ्तारी.
export const SFX = '[\\p{L}\\p{M}]*';
// Words that turn "share your OTP" into "do not share your OTP".
const NEG_EN = "(?:do not|don[’']?t|dont|never|not|no need to)";
const NEG_HI = '(?:mat|na|nahi|nahin|kabhi bhi|मत|ना|न|नहीं|कभी भी)';

// "TRAI never calls to disconnect your number" is advice, not a threat.
const NOT_AFTER = "(?<!(?:never|not|n[’']t|no one|nobody|nahi|nahin|kabhi|नहीं|कभी)\\s+(?:\\S+\\s+){0,2})";
const unNegated = (...alts) => alts.map((a) => NOT_AFTER + '(?:' + a + ')');

// "No registration fee", "koi fee nahi hai": a real employer saying it does not charge.
const NO_FEE_BEFORE = '(?<!(?:no|zero|without|koi|कोई|बिना)\\s+(?:\\S+\\s+)?)';
const NO_FEE_AFTER = "(?!\\s+(?:nahi|nahin|नहीं|is not|isn[’']t|will not|won[’']t))";

// Hindi spellings vary between फ and फ़, ज and ज़, etc. Make the nukta optional everywhere.
const withNukta = (s) => s.normalize('NFC').replace(/([कखगजडढफय])\u093C?/g, '$1\u093C?');

/** Build a cue from alternative regex sources, with Unicode word boundaries. */
export function cue(...alts) {
  return new RegExp(B + '(?:' + alts.map(withNukta).join('|') + ')' + E, 'giu');
}

// Things that people are rightly told to keep private; "don't tell anyone your OTP" is advice, not secrecy.
const PRIVATE = '(?:otp|pin|mpin|cvv|password|ओटीपी|पिन|पासवर्ड)';
const AMOUNT = '(?:₹|rs\\.?|inr|rupees?)\\s?\\d[\\d,]*(?:\\.\\d+)?|\\d[\\d,]*(?:\\.\\d+)?\\s?(?:rs|rupees?|rupaye|रुपये|रुपए|lakhs?|lacs?|crores?|लाख|करोड़)';

// Any link: full URLs, www., and bare domains like sbi-kyc.xyz or bit.ly/abc.
export const URL_RE = /(?:https?:\/\/|www\.)[^\s<>"'`]+|(?<![@\p{L}\p{N}.])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|xyz|top|info|live|link|click|site|online|shop|icu|buzz|ly|me|co|cc|gd|io|app|vip|club|work|rest|cyou|sbs|cfd|lol|at|to|it|bank|sbi|gov\.in|nic\.in|co\.in|org\.in)(?![\p{L}\p{N}])(?:\/[^\s<>"'`]*)?/giu;

// ---------------------------------------------------------------- shared cues

export const C = {
  authority: cue(
    'cbi', 'c\\.b\\.i\\.?', 'police', 'cyber ?(?:crime|cell|police|branch|department)', 'crime branch',
    'narcotics' + SFX, 'ncb', 'customs?(?: department| officer| officials?)?', 'enforcement directorate',
    'ed (?:officer|department|office|ki team|ke (?:officer|adhikari)|wale)', 'income ?tax (?:officer|department|dept)', 'rbi', 'reserve bank',
    'trai', 'department of telecom' + SFX, 'telecom department', 'dot (?:officer|department)',
    'supreme court', 'high court', 'judge', 'magistrate', 'ips officer', 'inspector', 'dcp', 'interpol',
    'thana', 'thane (?:se|me|mein)',
    'पुलिस', 'सीबीआई', 'क्राइम ब्रांच', 'साइबर (?:सेल|क्राइम|पुलिस)', 'कस्टम' + SFX, 'नारकोटिक्स',
    'ईडी', 'आरबीआई', 'रिज़र्व बैंक', 'ट्राई', 'दूरसंचार विभाग', 'सुप्रीम कोर्ट', 'हाई कोर्ट', 'जज',
    'इंस्पेक्टर', 'थान' + SFX,
  ),
  legal: cue(
    'arrest' + SFX, 'warrant' + SFX, 'fir', 'f\\.i\\.r\\.?', 'case (?:has been |is |was |will be )?(?:registered|filed|booked|lodged)',
    'money ?launder' + SFX, 'legal action', 'jail', 'illegal' + SFX, 'drugs?', 'mdma', 'contraband',
    'fake passports?', 'hawala', 'terror' + SFX, 'gira?ft?aa?r' + SFX, 'case darj',
    'गिरफ्तार' + SFX, 'वारंट', 'एफआईआर', 'मनी लॉन्ड्रिंग', 'कानूनी कार्रवाई', 'जेल', 'केस दर्ज', 'ड्रग' + SFX, 'अवैध',
  ),
  video: cue(
    'video ?call' + SFX, 'skype', 'stay on (?:the )?(?:call|camera|video)', 'camera on',
    NEG_EN + ' (?:disconnect|cut|end) (?:the |this )?call', 'call (?:mat|na) kat' + SFX,
    'वीडियो कॉल', 'स्काइप', 'कैमरा (?:चालू|ऑन)',
  ),
  secrecy: cue(
    NEG_EN + ' (?:tell|inform|share this with|discuss (?:this|it) with) (?:anyone|anybody|your (?:family|parents|husband|wife|son|daughter|children|friends|bank))(?! (?:your |the |this )?' + PRIVATE + ')',
    NEG_EN + ' discuss (?:this |it )?with (?:anyone|anybody|(?:your )?(?:family|parents|husband|wife|friends|relatives))', 'secret (?:matter|case|investigation)', 'keep (?:it|this|the matter) (?:confidential|secret)', 'confidential (?:investigation|matter|case|inquiry)', 'national secret',
    '(?<!' + PRIVATE + ' )kisi ko (?:bhi )?(?:mat|na|nahi) (?:batana|bata|bataye|batayein|bataiye|batao|bataein)',
    '(?:(?:ghar|family|parivar) (?:walon|wale|walo|waalon)?|mummy|mumma|mom|maa|papa|dad|bhaiya|didi|biwi|pati) ?ko (?:bhi )?(?:mat|na|nahi) (?:batana|bata|batao|bataye|batayein|bataiye)',
    '(?<!' + PRIVATE + ' )किसी को (?:भी )?(?:मत|ना|न|नहीं) (?:बताना|बताएं|बताएँ|बताइए|बताओ|बताये)', 'गोपनीय',
    '(?:घर|परिवार) (?:वालों|वाले)? ?को (?:भी )?(?:मत|ना|न|नहीं) बता' + SFX,
  ),
  digitalArrest: cue('digital(?:ly)? arrest' + SFX, 'डिजिटल अरेस्ट', 'डिजिटल गिरफ्तारी', 'digital gira?ft?aa?r' + SFX),
  pay: cue(
    'pay (?:the |a |an |your )?(?:' + AMOUNT + '|now|immediately|fine|penalty|fee|fees|charges?|amount|money|deposit)',
    'transfer (?:the |your )?(?:' + AMOUNT + '|money|amount|funds|savings)', 'send (?:the |your )?(?:' + AMOUNT + '|money|amount|payment)',
    'deposit (?:the |your )?(?:' + AMOUNT + '|money|amount)', 'make (?:a |the )?payment', 'verification (?:amount|fee|charges?)',
    'security deposit', 'processing (?:fee|charges?)', 'registration (?:fee|charges?|amount)', 'refundable (?:deposit|amount|fee)',
    '(?:safe|secure|rbi|verification|government) account', 'paise? (?:bhej|transfer|jama|daal|dal|de)' + SFX,
    '(?:payment|pay|transfer) kar' + SFX, '(?:' + AMOUNT + '|\\d[\\d,]{2,}) (?:(?:rs|rupaye|rupees) )?(?:bhej|transfer|jama|pay|de)' + SFX,
    '\\d[\\d,]{2,} (?:रुपये |रुपए )?(?:भेज|ट्रांसफर|जमा)' + SFX,
    'पैसे (?:भेज|ट्रांसफर|जमा)' + SFX, 'भुगतान कर' + SFX, 'ट्रांसफर कर' + SFX, 'जमा कर' + SFX,
  ),
  urgency: cue(
    'within (?:\\d+|one|two|few) ?(?:hours?|hrs?|minutes?|mins?|days?)', 'in (?:the )?next \\d+ ?(?:hours?|hrs?|minutes?|mins?)',
    'today itself', 'by today', 'tonight', 'immediately', 'urgent' + SFX, 'right now', 'asap',
    'last (?:date|day|chance|warning|reminder|notice)', 'final (?:warning|notice|reminder)',
    'abhi ke abhi', 'turant', 'jaldi', 'aaj (?:raat|hi|shaam)', '\\d+ ?(?:ghante|ghanton|minute) (?:me|mein|ke andar)',
    'तुरंत', 'अभी', 'जल्दी', 'आज रात', 'आज ही', '\\d+ घंटे' + SFX, 'तत्काल',
  ),
  threat: cue(...unNegated(
    'block' + SFX, 'suspend' + SFX, 'deactivat' + SFX, 'disconnect' + SFX, 'terminat' + SFX, 'freez' + SFX, 'frozen', 'locked',
    'legal action', 'penalt' + SFX), 'bandh? (?:ho|kar|kiya|kiye)' + SFX, 'kat (?:jayega|jaega|denge|diya|jayegi|jaegi)',
    'ब्लॉक', 'बंद (?:हो|कर|कि)' + SFX, 'काट (?:दिया|दी|दिए|देंगे)' + SFX, 'निलंबित', 'कट (?:जाएगा|जायेगा|जाएगी|जायेगी)',
  ),
  contact: cue(
    '(?:call|contact|whatsapp|message|sms|dial|ring) (?:us |me |our (?:officer|executive|team) )?(?:on|at|to)?\\s?(?:\\+?91[\\s-]?)?[6-9]\\d{4}[\\s-]?\\d{5}',
    '(?:call|contact) (?:the |our )?(?:officer|executive|helpline|customer care)',
    '(?:\\+?91[\\s-]?)?[6-9]\\d{4}[\\s-]?\\d{5} (?:par|pe|पर) (?:call|contact|कॉल|संपर्क)' + SFX,
    '(?:officer|adhikari|executive|helpline|अधिकारी)(?: \\S+){0,4}? (?:\\+?91[\\s-]?)?[6-9]\\d{4}[\\s-]?\\d{5}',
  ),
  receive: cue(
    'receiv' + SFX, 'to get (?:the |your )?(?:money|payment|amount|refund|cashback|prize|reward)', 'claim' + SFX, 'refund' + SFX,
    'cash ?back', 'prize money', '(?:the )?money (?:comes|will come|gets credited|will be credited) (?:to|in)' + SFX, '(?:sent|send|sending) you (?:a |the )?(?:payment |money |collect |upi )?request', 'paise (?:aa|mil|lene|paane)' + SFX, '(?:lene|paane|milne) ke liye',
    'पैसे (?:पाने|लेने|मिल)' + SFX, 'रिफंड', 'कैशबैक', 'प्राप्त कर' + SFX,
  ),
  pinOrScan: cue(
    '(?:enter|type|put|daal|dal)' + SFX + ' (?:your |apna |the )?(?:upi |atm )?(?:pin|mpin)', 'scan (?:this |the |my |our )?(?:qr|code|barcode)' + SFX,
    'qr ?code', 'approve (?:the |this |my )?(?:request|collect request|payment request)', 'accept (?:the |this |my )?(?:payment |collect )?request',
    'collect request', 'approve (?:it|that)', '(?:upi )?pin (?:daal|dal|daalo|dalo|enter)' + SFX,
    'क्यूआर', 'स्कैन', 'पिन (?:डाल|दर्ज)' + SFX,
  ),
};

// Request to share an OTP. The verb must not be negated ("do not share your OTP").
const OTP = '(?:otp|o\\.t\\.p\\.?|one[ -]time (?:password|pin|code)|verification code|security code|[46][ -]digit (?:code|otp)|ओटीपी)';
const VERB_EN = '(?:share|send|tell|give|forward|read out|read|provide|say|whatsapp)';
const VERB_HI = '(?:batao|bata do|bata dijiye|bataiye|bata de|batayein|bhejo|bhej do|bhej dijiye|bhejiye|share karo|share kar do|share kijiye|send karo|forward karo|बताओ|बता दो|बता दें|बताइए|बताएं|बताएँ|भेजो|भेज दो|भेजें|भेजिए|शेयर करो|शेयर करें)';
export const OTP_REQUEST = [
  new RegExp(B + '(?:read out|read|tell|say) (?:me )?(?:the |that |this )?(?:code|pin)(?: (?:to me|you (?:got|get|received)))?' + E, 'giu'),
  new RegExp(B + `(?<!${NEG_EN}\\s+(?:\\S+\\s+)?)` + VERB_EN + '(?:\\s+\\S+){0,3}?\\s+' + OTP + E, 'giu'),
  new RegExp(B + OTP + '(?:\\s+\\S+){0,3}?\\s+' + `(?<!${NEG_HI}\\s+)` + withNukta(VERB_HI) + E, 'giu'),
];
// "Share the OTP with the delivery agent" is how many real deliveries work.
const DELIVERY_OTP = cue('delivery (?:agent|associate|executive|partner|boy|person)', 'डिलीवरी (?:एजेंट|बॉय|पार्टनर)');
const SECRET = '(?:upi pin|mpin|atm pin|card pin|pin|cvv|card number|card details|password|net ?banking (?:password|details|id)|login details|पिन|पासवर्ड|सीवीवी)';
export const SECRET_REQUEST = [
  new RegExp(B + `(?<!${NEG_EN}\\s+(?:\\S+\\s+)?)` + '(?:share|send|tell|give|provide|confirm|verify|update)(?:\\s+\\S+){0,2}?\\s+' + SECRET + E, 'giu'),
  new RegExp(B + SECRET + '(?:\\s+\\S+){0,3}?\\s+' + `(?<!${NEG_HI}\\s+)` + withNukta(VERB_HI) + E, 'giu'),
];

// Sentences that state how officials behave ("CBI never asks you to stay on a video call",
// "there is no such thing as a digital arrest") are advice, not a threat. Cue hits inside them
// are ignored, except for cues that are commands to the reader (secrecy, stay on call).
// "do not" alone is left out on purpose: scams say "do not tell anyone", "do not disconnect".
export const ADVICE = /(?:never|no such thing|there is no|is not real|does ?n[o’']t|do not (?:ask|call|arrest|demand)|will not|won[’']t|kabhi (?:bhi )?nahi[n]?|nahi (?:hota|hoti|karti|karte|karta|maangta|maangti|maangte)|कभी|ऐसा कुछ नहीं|कोई चीज़ नहीं|नहीं (?:होती|होता|करती|करते|करता|माँगती|मांगती|माँगता|मांगता|माँगते|मांगते))/iu;
export const ADVICE_EXEMPT = new Set(['secrecy', 'video', 'otp']);

// ---------------------------------------------------------------- patterns

// rules: the pattern fires when every cue named in one rule has a match; the best rule's
// weight wins. unless: if any of these match, the pattern is skipped.
export const PATTERNS = [
  {
    id: 'digital_arrest',
    name: { en: 'Fake "digital arrest" by police / CBI / customs', hi: 'नकली "डिजिटल अरेस्ट" (पुलिस / सीबीआई / कस्टम)' },
    cues: { digitalArrest: C.digitalArrest, authority: C.authority, legal: C.legal, video: C.video, secrecy: C.secrecy, pay: C.pay },
    rules: [
      { need: ['digitalArrest'], w: 0.92 },
      { need: ['authority', 'legal', 'video'], w: 0.92 },
      { need: ['authority', 'legal', 'secrecy'], w: 0.9 },
      { need: ['authority', 'legal', 'pay'], w: 0.85 },
      { need: ['authority', 'video', 'pay'], w: 0.85 },
    ],
    why: {
      en: 'There is no such thing as a "digital arrest". Police, CBI, ED, customs and judges do not arrest anyone over a video call or ask for money to settle a case. The Home Ministry has warned about this exact script.',
      hi: '"डिजिटल अरेस्ट" जैसी कोई चीज़ नहीं होती। पुलिस, सीबीआई, ईडी, कस्टम या जज वीडियो कॉल पर गिरफ्तार नहीं करते और केस निपटाने के लिए पैसे नहीं माँगते। गृह मंत्रालय ने ठीक इसी तरीके के बारे में चेतावनी दी है।',
    },
    sources: ['mha_digital_arrest', 'ncrp'],
  },
  {
    id: 'courier_drugs',
    name: { en: 'Parcel "with drugs" / customs seizure', hi: 'पार्सल में "ड्रग्स" / कस्टम ज़ब्ती' },
    cues: {
      parcel: cue('parcel' + SFX, 'courier' + SFX, 'package' + SFX, 'shipment' + SFX, 'consignment' + SFX, 'fedex', 'dhl', 'blue ?dart', 'पार्सल', 'कूरियर', 'पैकेट'),
      illegal: cue('drugs?', 'narcotics?', 'mdma', 'contraband', 'fake passports?', 'illegal (?:items?|goods|substances?)', 'seized', 'ganja', 'ड्रग' + SFX, 'नशीले', 'अवैध', 'ज़ब्त', 'नकली पासपोर्ट'),
      authority: C.authority,
    },
    rules: [{ need: ['parcel', 'illegal'], w: 0.88 }],
    why: {
      en: 'The "your parcel has drugs or fake passports" call is how most digital-arrest scams begin. Courier companies and customs do not call you to settle a case for money.',
      hi: '"आपके पार्सल में ड्रग्स या नकली पासपोर्ट मिले हैं" वाली कॉल से ही ज़्यादातर डिजिटल अरेस्ट ठगी शुरू होती है। कूरियर कंपनी या कस्टम पैसे लेकर केस खत्म करने के लिए फ़ोन नहीं करते।',
    },
    sources: ['mha_digital_arrest', 'ncrp'],
  },
  {
    id: 'delivery_fee',
    name: { en: 'Fake delivery: "parcel on hold, update address / pay fee"', hi: 'नकली डिलीवरी: "पार्सल रुका है, पता अपडेट करें / फ़ीस दें"' },
    cues: {
      parcel: cue('parcel' + SFX, 'package' + SFX, 'shipment' + SFX, 'courier' + SFX, 'india ?post', 'delivery', 'पार्सल', 'डिलीवरी', 'पैकेट', 'इंडिया पोस्ट'),
      held: cue('on hold', 'held', 'undeliver' + SFX, 'could not be delivered', 'cannot be delivered', 'unable to deliver', '(?:incomplete|wrong|incorrect) address', 'update (?:your )?(?:address|details)', 're-?deliver' + SFX, 'returned to (?:the )?(?:sender|warehouse)', 'रुका', 'पता (?:अपडेट|अधूरा|गलत)'),
      link: URL_RE,
      fee: cue('(?:re-?delivery|small|nominal|address|handling|shipping) (?:fee|charges?)', 'pay (?:' + AMOUNT + ')', '(?:' + AMOUNT + ') (?:fee|charges?)'),
    },
    rules: [{ need: ['parcel', 'held', 'link'], w: 0.75 }, { need: ['parcel', 'held', 'fee'], w: 0.8 }],
    why: {
      en: 'Real couriers do not send links asking you to "update address" or pay a small fee to release a parcel. These links collect card details or OTPs.',
      hi: 'असली कूरियर कंपनी "पता अपडेट करें" या छोटी फ़ीस भरने के लिंक नहीं भेजती। ऐसे लिंक कार्ड की जानकारी या ओटीपी चुराते हैं।',
    },
    sources: ['rbi_beaware', 'chakshu'],
  },
  {
    id: 'kyc_block',
    name: { en: 'KYC / PAN update or "account will be blocked"', hi: 'केवाईसी / पैन अपडेट या "खाता बंद हो जाएगा"' },
    cues: {
      kyc: cue('e-?kyc', 'kyc', 'k\\.y\\.c\\.?', 'pan ?card', 'pan (?:number|details|update|link)', 'aadhaa?r (?:update|link|verification|details)', 'केवाईसी', 'पैन कार्ड', 'आधार (?:अपडेट|लिंक)'),
      bank: cue('bank', 'a/c', 'account', 'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'pnb', 'bob', 'canara', 'yono', 'paytm', 'phonepe', 'gpay', 'खाता', 'बैंक'),
      threat: C.threat,
      urgency: C.urgency,
      channel: [URL_RE, /\S+\.apk(?![\p{L}\p{N}])/giu],
      contact: C.contact,
    },
    rules: [
      { need: ['kyc', 'threat', 'channel'], w: 0.85 },
      { need: ['kyc', 'threat', 'contact'], w: 0.85 },
      { need: ['kyc', 'urgency', 'channel'], w: 0.75 },
      { need: ['kyc', 'bank', 'threat'], w: 0.55 },
    ],
    why: {
      en: 'Banks do not block accounts through SMS links or ask you to update KYC on a link or a phone call. Update KYC only at your branch or in the bank\'s own app that you installed yourself.',
      hi: 'बैंक SMS लिंक से खाता बंद नहीं करते और लिंक या फ़ोन कॉल पर केवाईसी अपडेट नहीं करवाते। केवाईसी सिर्फ़ अपनी ब्रांच में या खुद डाउनलोड किए बैंक के ऐप में ही अपडेट करें।',
    },
    sources: ['rbi_beaware', 'rbi_kehta_hai'],
  },
  {
    id: 'electricity_cut',
    name: { en: '"Electricity will be cut tonight"', hi: '"आज रात बिजली कट जाएगी"' },
    cues: {
      elec: cue('electricity', 'electric(?:ity)? (?:bill|connection|supply|board|office)', 'power (?:supply|connection|cut)', 'bijli', 'light (?:connection|bill)', 'bses', 'msedcl', 'mseb', 'tata power', 'adani electricity', 'uppcl', 'बिजली', 'विद्युत'),
      cut: cue(...unNegated('disconnect' + SFX, '(?:will be |be )?cut'), 'kat (?:jayega|jaegi|jayegi|jaega|di jayegi|diya jayega)', 'kaa?t (?:di|diya|de|denge|dege|dia)(?: (?:jayegi|jaegi|jaayegi|jayega|jaega|jaayega|jaenge|jayenge))?', 'band (?:ho|kar)' + SFX, 'काट' + SFX, 'कट (?:जाएगा|जायेगा|जाएगी|जायेगी)', 'बंद (?:हो|कर)' + SFX),
      when: cue('tonight', 'today', 'aaj (?:raat|hi)', '\\d{1,2}[:.]\\d{2} ?(?:pm|baje)?', '\\d{1,2} ?(?:pm|baje)', 'आज रात', 'आज', 'बजे'),
      bill: cue('(?:previous|last|pichhle|pichle) (?:month(?:\'?s)? )?bill', 'bill (?:not|nahi|was not) (?:updated|update|paid)', 'bill update', 'पिछले (?:महीने का )?बिल', 'बिल अपडेट'),
      contact: C.contact,
    },
    rules: [
      { need: ['elec', 'cut', 'contact'], w: 0.88 },
      { need: ['elec', 'cut', 'bill'], w: 0.85 },
      { need: ['elec', 'cut', 'when'], w: 0.6 },
    ],
    why: {
      en: 'Electricity boards do not message you to call an "officer" on a mobile number to avoid a cut tonight. PIB Fact Check has called these notices fake many times. Check your bill only on the board\'s own website or app.',
      hi: 'बिजली विभाग "आज रात कनेक्शन कटने" से बचने के लिए किसी "अधिकारी" के मोबाइल नंबर पर कॉल करने का मैसेज नहीं भेजता। पीआईबी फ़ैक्ट चेक ने ऐसे नोटिस को कई बार फ़र्ज़ी बताया है। बिल सिर्फ़ बिजली विभाग की अपनी वेबसाइट या ऐप पर देखें।',
    },
    sources: ['pib_factcheck', 'chakshu'],
  },
  {
    id: 'otp_request',
    name: { en: 'Someone is asking for your OTP', hi: 'कोई आपका ओटीपी माँग रहा है' },
    cues: { otp: OTP_REQUEST },
    unless: [DELIVERY_OTP],
    rules: [{ need: ['otp'], w: 0.85 }],
    why: {
      en: 'An OTP is the key to your account. No bank, company or government office will ever ask you to tell or forward it. Anyone who asks is trying to take your money.',
      hi: 'ओटीपी आपके खाते की चाबी है। कोई भी बैंक, कंपनी या सरकारी दफ़्तर ओटीपी बताने या भेजने को नहीं कहता। जो माँगे, वह आपके पैसे निकालना चाहता है।',
    },
    sources: ['rbi_beaware', 'rbi_kehta_hai'],
  },
  {
    id: 'upi_receive_trick',
    name: { en: '"Scan / enter PIN to receive money"', hi: '"पैसे पाने के लिए स्कैन करें / पिन डालें"' },
    cues: { receive: C.receive, pinOrScan: C.pinOrScan },
    rules: [{ need: ['receive', 'pinOrScan'], w: 0.88 }],
    why: {
      en: 'You never need to scan a QR code, enter your UPI PIN or approve a request to receive money. Entering the PIN always sends money out of your account.',
      hi: 'पैसे पाने के लिए कभी भी QR स्कैन करने, UPI पिन डालने या रिक्वेस्ट अप्रूव करने की ज़रूरत नहीं होती। पिन डालने से पैसा हमेशा आपके खाते से जाता है।',
    },
    sources: ['rbi_beaware', 'rbi_kehta_hai'],
  },
  {
    id: 'task_job',
    name: { en: 'Part-time "task" job (like videos, rate hotels)', hi: 'पार्ट-टाइम "टास्क" जॉब (वीडियो लाइक, होटल रिव्यू)' },
    cues: {
      job: cue('part[- ]?time', 'work from home', 'wfh', 'ghar (?:baithe|se)', 'home based', 'job', 'naukri', 'earn' + SFX, 'income', 'salary', 'kamai', 'kamaye' + SFX, 'पार्ट टाइम', 'घर बैठे', 'नौकरी', 'कमाई', 'कमाएं'),
      likeTask: cue('(?:like|liking|likes) (?:youtube |insta(?:gram)? |simple )?(?:videos?|posts?|pages?|reels?)', 'subscrib' + SFX + ' (?:to )?(?:youtube )?channels?', '(?:rate|rating|review|reviewing) (?:hotels?|products?|restaurants?|movies?)', '(?:videos?|posts?|reels?|pages?) like kar' + SFX, 'google reviews?', 'prepaid tasks?', 'merchant tasks?', 'वीडियो लाइक'),
      task: cue('(?:like|liking|likes) (?:youtube |insta(?:gram)? |simple )?(?:videos?|posts?|pages?|reels?)', 'subscrib' + SFX + ' (?:to )?(?:youtube )?channels?', '(?:rate|rating|review|reviewing) (?:hotels?|products?|restaurants?|movies?)', '(?:videos?|posts?|reels?|pages?) like kar' + SFX, 'google reviews?', 'simple tasks?', 'prepaid tasks?', 'merchant tasks?', 'task' + SFX, 'वीडियो लाइक', 'टास्क'),
      money: cue('(?:' + AMOUNT + '|\\d[\\d,]{2,}) ?(?:per|/|a day|daily|every|roz|रोज़|प्रतिदिन)', 'per (?:day|task|like|video|review)', 'daily (?:income|earning|payment|payout)', 'roz (?:ke|kamaye|kamao)', 'रोज़ाना'),
      channel: cue('telegram', 'whatsapp', 'tg', 'टेलीग्राम', 'व्हाट्सऐप'),
    },
    rules: [
      { need: ['job', 'task', 'money'], w: 0.85 },
      { need: ['likeTask', 'money'], w: 0.8 },
      { need: ['task', 'money', 'channel'], w: 0.8 },
      { need: ['job', 'money', 'channel'], w: 0.55 },
    ],
    why: {
      en: 'Paying people per "like" or per review is a known trap. The first few payments are real so you trust them; then you are asked to deposit money for "prepaid tasks" and it never comes back.',
      hi: 'हर "लाइक" या रिव्यू के पैसे देना एक जाना-पहचाना जाल है। शुरू में थोड़े पैसे सच में मिलते हैं ताकि भरोसा हो जाए; फिर "प्रीपेड टास्क" के लिए पैसे जमा करवाए जाते हैं जो कभी वापस नहीं आते।',
    },
    sources: ['ncrp'],
  },
  {
    id: 'job_fee',
    name: { en: 'Job offer that asks for a fee', hi: 'नौकरी के बदले फ़ीस' },
    cues: {
      job: cue('job', 'vacancy', 'vacancies', 'offer letter', 'appointment letter', '(?:you are|you have been|aap) (?:selected|shortlisted)', 'selected for', 'interview', 'recruitment', 'naukri', 'नौकरी', 'भर्ती', 'चयन', 'ऑफ़र लेटर'),
      fee: cue(...['registration (?:fee|charges?|amount)', 'security (?:deposit|fee|amount)', 'processing (?:fee|charges?)', 'training (?:fee|charges?)', 'refundable', 'joining (?:fee|kit)', 'uniform (?:fee|charges?)', 'document(?:ation)? (?:fee|charges?)', 'पंजीकरण शुल्क', 'रजिस्ट्रेशन (?:फ़ीस|शुल्क)', 'सिक्योरिटी (?:डिपॉज़िट|फ़ीस)'].map((a) => NO_FEE_BEFORE + '(?:' + a + ')' + NO_FEE_AFTER)),
    },
    rules: [{ need: ['job', 'fee'], w: 0.85 }],
    why: {
      en: 'Real employers do not charge you to get a job. A "registration fee", "security deposit" or "training fee" for an offer letter is the scam.',
      hi: 'असली कंपनी नौकरी देने के पैसे नहीं लेती। ऑफ़र लेटर के लिए "रजिस्ट्रेशन फ़ीस", "सिक्योरिटी डिपॉज़िट" या "ट्रेनिंग फ़ीस" माँगना ही ठगी है।',
    },
    sources: ['rbi_beaware', 'ncrp'],
  },
  {
    id: 'investment_group',
    name: { en: 'Guaranteed-return trading / investment group', hi: 'पक्के मुनाफ़े वाला ट्रेडिंग / निवेश ग्रुप' },
    cues: {
      invest: cue('invest' + SFX, 'trading', 'intraday', 'nifty', 'bank ?nifty', 'commodity', 'stock market', 'stocks?', 'share market', 'shares', 'ipo', 'crypto' + SFX, 'bitcoin', 'usdt', 'forex', 'f&o', 'options', 'portfolio', 'mutual funds?', 'निवेश', 'शेयर', 'ट्रेडिंग', 'क्रिप्टो'),
      promise: cue('guarantee' + SFX, 'assured', 'double (?:your )?(?:money|investment|amount)', 'paisa double', 'daily (?:profit|returns?)', '\\d{1,3} ?% (?:returns?|profit|monthly|daily|weekly|per (?:day|week|month))', '\\d{1,2}x (?:returns?|profit)', 'risk[- ]free', 'no risk', 'zero risk', 'no loss', '\\d{2,3} ?% accura' + SFX, 'insider', 'sure[- ]?shot', 'पक्का मुनाफ़ा', 'गारंटी', 'दोगुना', 'बिना जोखिम'),
      group: cue('vip group', '(?:whatsapp|telegram) group', 'stock (?:tips|calls)', 'trading (?:tips|group|app|platform)', 'institutional account', 'mentor', 'professor', 'ग्रुप'),
    },
    rules: [{ need: ['invest', 'promise'], w: 0.85 }, { need: ['invest', 'group'], w: 0.55 }],
    why: {
      en: 'No real investment guarantees high or fixed daily returns. Fake trading apps show big "profits" on screen but you can never withdraw. Check any adviser on SEBI\'s site first.',
      hi: 'कोई भी असली निवेश बड़ा या रोज़ का पक्का मुनाफ़ा नहीं देता। नकली ट्रेडिंग ऐप स्क्रीन पर बड़ा "मुनाफ़ा" दिखाते हैं पर पैसा कभी निकलता नहीं। किसी भी सलाहकार को पहले SEBI की साइट पर जाँचें।',
    },
    sources: ['sebi_investor', 'sachet', 'ncrp'],
  },
  {
    id: 'lottery_prize',
    name: { en: 'Lottery / KBC / lucky-draw prize', hi: 'लॉटरी / केबीसी / लकी ड्रॉ इनाम' },
    cues: {
      prize: cue('lottery', 'lucky draw', 'lucky winner', 'kbc', 'kaun banega crorepati', 'you (?:have )?won', 'winner', 'jackpot', 'prize', 'inaam', 'jeet' + SFX, 'लॉटरी', 'लकी ड्रॉ', 'इनाम', 'जीत' + SFX, 'केबीसी', 'कौन बनेगा करोड़पति'),
      claim: cue('claim' + SFX, 'processing (?:fee|charges?)', '(?:gst|tax|tds) (?:charges?|amount|fee)', 'registration (?:fee|charges?)', 'pay (?:' + AMOUNT + ')', 'contact', 'call', 'whatsapp', 'lene ke liye', 'पाने के लिए', 'शुल्क'),
      big: cue('(?:' + AMOUNT + ')', 'lakh' + SFX, 'crore' + SFX, 'car', 'iphone', 'लाख', 'करोड़', 'कार'),
    },
    rules: [{ need: ['prize', 'big', 'claim'], w: 0.85 }, { need: ['prize', 'claim'], w: 0.5 }],
    why: {
      en: 'You cannot win a lottery or lucky draw you never entered. A real prize never asks you to pay "tax" or a "processing fee" first.',
      hi: 'जिस लॉटरी या लकी ड्रॉ में आपने हिस्सा ही नहीं लिया, उसमें आप जीत नहीं सकते। असली इनाम के लिए पहले "टैक्स" या "प्रोसेसिंग फ़ीस" नहीं भरनी पड़ती।',
    },
    sources: ['rbi_beaware', 'ncrp'],
  },
  {
    id: 'remote_access',
    name: { en: 'Asks you to install a screen-sharing app', hi: 'स्क्रीन-शेयर ऐप डाउनलोड करवाना' },
    cues: {
      app: cue('any ?desk', 'team ?viewer', 'quick ?support', 'rust ?desk', 'airdroid', 'ammyy', 'alpemix', 'screen ?shar' + SFX, 'remote (?:access|control|desktop)', 'स्क्रीन शेयर'),
      install: cue('download' + SFX, 'install' + SFX, 'open', 'share', 'code', 'id', 'डाउनलोड', 'इंस्टॉल'),
    },
    rules: [{ need: ['app', 'install'], w: 0.85 }, { need: ['app'], w: 0.5 }],
    why: {
      en: 'Apps like AnyDesk, TeamViewer and QuickSupport let a stranger see and control your phone, including your OTPs. No bank or customer-care agent needs this.',
      hi: 'AnyDesk, TeamViewer, QuickSupport जैसे ऐप से अजनबी आपका फ़ोन देख और चला सकता है, ओटीपी भी। किसी बैंक या कस्टमर केयर को इसकी ज़रूरत नहीं होती।',
    },
    sources: ['rbi_beaware'],
  },
  {
    id: 'sextortion',
    name: { en: 'Threat to leak a private video', hi: 'निजी वीडियो वायरल करने की धमकी' },
    cues: {
      media: cue('video', 'photos?', 'pics?', 'clip', 'recording', 'nude', 'obscene', 'private', 'objectionable', 'वीडियो', 'फ़ोटो', 'अश्लील', 'नग्न'),
      leak: cue('viral', 'leak' + SFX, 'upload' + SFX, 'post (?:it )?on', 'send (?:it )?to (?:your )?(?:family|contacts|friends|relatives|wife|husband|parents)', 'share (?:it )?with (?:your )?(?:family|contacts|friends|relatives)', 'youtube', 'वायरल', 'अपलोड', 'घरवालों को भेज' + SFX),
      pay: cue('pay', 'money', 'paise', 'transfer', 'send (?:me )?\\d', '\\d+ ?k', 'delete (?:karne|kar)', 'to delete', 'otherwise', 'warna', '(?:' + AMOUNT + ')', 'पैसे', 'वरना', 'डिलीट'),
    },
    rules: [{ need: ['media', 'leak', 'pay'], w: 0.88 }],
    why: {
      en: 'Paying never makes this stop; they ask again. Do not pay, do not reply, keep the screenshots and report it. You are the victim of a crime, not the one at fault.',
      hi: 'पैसे देने से यह कभी नहीं रुकता; वे फिर माँगते हैं। पैसे न दें, जवाब न दें, स्क्रीनशॉट संभाल कर रखें और रिपोर्ट करें। आप अपराध के शिकार हैं, दोषी नहीं।',
    },
    sources: ['ncrp'],
  },
  {
    id: 'relative_emergency',
    name: { en: '"Your relative is in trouble, send money now"', hi: '"आपका रिश्तेदार मुसीबत में है, तुरंत पैसे भेजें"' },
    cues: {
      ask: cue('bhej (?:do|dijiye|dena|de)', 'maang (?:rahe|raha|rahi)', 'transfer kar (?:do|dijiye)', 'भेज (?:दो|दीजिए|दें)', 'माँग (?:रहे|रहा|रही)'),
      relative: cue('your (?:son|daughter|husband|wife|father|mother|brother|sister|grandson|granddaughter|nephew|child)', 'aap(?:ka|ki|ke) (?:beta|beti|bhai|behen|pati|patni|papa|bachcha|pota|poti)', 'beta', 'beti', 'papa', 'mummy', 'mom', 'dad', 'uncle', 'आपका (?:बेटा|भाई|पति|पोता)', 'आपकी (?:बेटी|बहन|पत्नी|पोती)', 'बेटा', 'बेटी', 'पापा', 'मम्मी'),
      trouble: cue('accident', 'hospital', 'arrested', 'police (?:station|custody)', 'custody', 'jail', 'kidnap' + SFX, 'in trouble', 'emergency', 'operation', 'mushkil', 'pakda', 'pakad liya', 'हादसा', 'एक्सीडेंट', 'अस्पताल', 'हिरासत', 'पकड़' + SFX, 'मुसीबत'),
      pay: C.pay,
      urgency: C.urgency,
    },
    rules: [{ need: ['relative', 'trouble', 'pay'], w: 0.82 }, { need: ['relative', 'trouble', 'ask'], w: 0.8 }, { need: ['relative', 'trouble', 'urgency'], w: 0.6 }],
    why: {
      en: 'Scammers pretend a family member is arrested or in hospital, sometimes with an AI-copied voice. Hang up and call that person, or someone with them, on the number you already have.',
      hi: 'ठग कहते हैं कि परिवार का कोई सदस्य पकड़ा गया है या अस्पताल में है, कभी-कभी AI से नकल की गई आवाज़ में। फ़ोन काटें और उसी व्यक्ति को, या उसके साथ वाले को, अपने पास पहले से सेव नंबर पर कॉल करें।',
    },
    sources: ['mha_digital_arrest', 'ncrp'],
  },
  {
    id: 'new_number',
    name: { en: '"This is my new number, send money"', hi: '"यह मेरा नया नंबर है, पैसे भेजो"' },
    cues: {
      newnum: cue('(?:this is|it\'?s) my new (?:number|no\\.?|phone)', 'new number', 'naya number', 'mera naya (?:number|no)', 'old (?:phone|number) (?:is )?(?:lost|broken|not working)', 'नया नंबर', 'मेरा नया'),
      pay: cue('send', 'transfer', 'pay', 'money', 'paise', 'bhej' + SFX, 'urgent' + SFX, 'help', '(?:' + AMOUNT + ')', 'पैसे', 'भेज' + SFX),
    },
    rules: [{ need: ['newnum', 'pay'], w: 0.72 }],
    why: {
      en: 'Call the person on their old number or ask a question only they would know before sending anything.',
      hi: 'कुछ भी भेजने से पहले उस व्यक्ति को पुराने नंबर पर कॉल करें या कोई ऐसा सवाल पूछें जिसका जवाब सिर्फ़ वही जानता हो।',
    },
    sources: ['ncrp'],
  },
  {
    id: 'army_buyer',
    name: { en: '"Army officer" buyer or seller on OLX', hi: 'OLX पर "आर्मी अफ़सर" खरीदार या विक्रेता' },
    cues: {
      army: cue('army', 'crpf', 'bsf', 'cisf', 'itbp', 'military', 'fauji', 'jawan', 'defen[cs]e (?:personnel|officer)', 'cantonment', 'canteen', 'आर्मी', 'फ़ौजी', 'जवान', 'सेना'),
      deal: cue('olx', 'quikr', 'marketplace', 'buy', 'sell' + SFX, 'advance', 'transfer(?:red)? (?:to|ho)', 'posting', 'bike', 'scooty', 'car', 'furniture', 'sofa', 'fridge', 'flat', 'rent', 'test (?:payment|transaction)', 'खरीद' + SFX, 'बेच' + SFX, 'एडवांस'),
      pinOrScan: C.pinOrScan,
      pay: C.pay,
    },
    rules: [{ need: ['army', 'deal', 'pinOrScan'], w: 0.85 }, { need: ['army', 'deal', 'pay'], w: 0.7 }],
    why: {
      en: 'Fraudsters pose as soldiers to seem trustworthy in buy-sell deals, then send a QR code or a "test payment" request. Never scan or enter your PIN to receive money.',
      hi: 'खरीद-बिक्री में भरोसा जीतने के लिए ठग खुद को फ़ौजी बताते हैं, फिर QR कोड या "टेस्ट पेमेंट" रिक्वेस्ट भेजते हैं। पैसे पाने के लिए कभी स्कैन न करें, पिन न डालें।',
    },
    sources: ['rbi_beaware'],
  },
  {
    id: 'instant_loan',
    name: { en: 'Instant loan with upfront fee or app link', hi: 'तुरंत लोन, पहले फ़ीस या ऐप लिंक' },
    cues: {
      loan: cue('loan' + SFX, 'credit limit', 'लोन', 'ऋण', 'कर्ज़'),
      easy: cue('instant' + SFX, 'pre-?approved', 'without (?:documents|cibil|credit check|salary slip)', 'no (?:cibil|documents|credit check)', 'bina (?:cibil|document)', 'low (?:interest|cibil)', 'in (?:\\d+|five|ten) minutes', 'turant', 'तुरंत', 'बिना (?:सिबिल|डॉक्यूमेंट)', 'प्री-?अप्रूव्ड'),
      ask: cue('processing (?:fee|charges?)', 'insurance (?:fee|charges?)', 'file (?:charge|charges|fee)', 'gst (?:charge|fee)', 'advance (?:fee|emi)', 'apk', 'download' + SFX, 'install' + SFX, 'click', 'link', 'फ़ीस', 'शुल्क', 'डाउनलोड'),
    },
    rules: [{ need: ['loan', 'easy', 'ask'], w: 0.75 }],
    why: {
      en: 'Illegal loan apps advertise instant loans with no checks, take fees upfront, and later threaten borrowers using their contacts and photos. Check a lender on RBI\'s Sachet portal first.',
      hi: 'गैरकानूनी लोन ऐप बिना जाँच के तुरंत लोन का लालच देते हैं, पहले फ़ीस लेते हैं, और बाद में फ़ोन के कॉन्टैक्ट और फ़ोटो से धमकाते हैं। किसी भी लोन देने वाले को पहले RBI के Sachet पोर्टल पर जाँचें।',
    },
    sources: ['sachet', 'rbi_beaware'],
  },
  {
    id: 'sim_block',
    name: { en: 'TRAI / DoT "your SIM will be blocked"', hi: 'ट्राई / दूरसंचार विभाग "आपकी सिम बंद हो जाएगी"' },
    cues: {
      telecom: cue('trai', 'department of telecom' + SFX, 'telecom department', 'dot', 'sim(?: card)?', 'mobile (?:number|connection|service)', 'your number', 'ट्राई', 'दूरसंचार', 'सिम', 'मोबाइल नंबर'),
      cut: cue(...unNegated('block' + SFX, 'disconnect' + SFX, 'deactivat' + SFX, 'suspend' + SFX, 'band (?:ho|kar)' + SFX, 'बंद (?:हो|कर)' + SFX, 'ब्लॉक')),
      when: cue('within (?:\\d+|two|2) ?(?:hours?|hrs?)', '\\d+ ?(?:hours?|hrs?|ghante)', 'today', 'illegal' + SFX, 'misuse' + SFX, 'complaint' + SFX, 'press (?:\\d|nine|zero)', '\\d (?:dabaye|dabayein|dabaiye)', '\\d+ घंटे' + SFX, 'दबाएं', 'शिकायत'),
      trai: cue('trai', 'department of telecom' + SFX, 'telecom department', 'dot (?:officer|department)', 'ट्राई', 'दूरसंचार विभाग'),
    },
    rules: [{ need: ['trai', 'cut'], w: 0.88 }, { need: ['telecom', 'cut', 'when'], w: 0.6 }],
    why: {
      en: 'TRAI does not call, message or disconnect anyone\'s number, and has not authorised any agency to do so. Only your own mobile operator disconnects numbers, for billing or KYC.',
      hi: 'ट्राई न किसी को कॉल या मैसेज करता है, न किसी का नंबर बंद करता है, और न ही उसने किसी एजेंसी को ऐसा करने का अधिकार दिया है। नंबर सिर्फ़ आपकी अपनी मोबाइल कंपनी बिल या केवाईसी की वजह से बंद करती है।',
    },
    sources: ['trai_disconnection', 'chakshu'],
  },
  {
    id: 'tax_refund',
    name: { en: 'Income tax / GST refund link', hi: 'इनकम टैक्स / जीएसटी रिफंड लिंक' },
    cues: {
      tax: cue('income ?tax', 'it department', 'itr', 'tax refund', 'gst refund', 'tds refund', 'आयकर', 'इनकम टैक्स', 'आईटीआर'),
      refund: cue('refund' + SFX, 'approved', 'credited', 'रिफंड', 'वापसी'),
      act: cue('click', 'verify (?:your )?(?:bank|account|details)', 'update (?:your )?(?:bank|account|details)', 'confirm (?:your )?(?:bank|account|details)', 'submit (?:your )?(?:bank|account|card)', 'link', 'apk', 'download' + SFX, 'क्लिक', 'लिंक'),
    },
    rules: [{ need: ['tax', 'refund', 'act'], w: 0.8 }],
    why: {
      en: 'The tax department credits refunds straight to the bank account in your return. It does not send links asking you to verify bank or card details. Check refund status only on incometax.gov.in.',
      hi: 'आयकर विभाग रिफंड सीधे रिटर्न में दिए बैंक खाते में भेजता है। वह बैंक या कार्ड की जानकारी "वेरिफ़ाई" करने के लिंक नहीं भेजता। रिफंड की स्थिति सिर्फ़ incometax.gov.in पर देखें।',
    },
    sources: ['incometax', 'rbi_beaware'],
  },
  {
    id: 'reward_points',
    name: { en: '"Redeem your reward points before they expire"', hi: '"रिवॉर्ड पॉइंट्स खत्म होने से पहले रिडीम करें"' },
    cues: {
      points: cue('reward ?points?', 'rewards?', '(?:sbi|hdfc|icici|axis|yono|credit card) points', 'redeem' + SFX, 'रिवॉर्ड', 'पॉइंट' + SFX),
      expire: cue('expir' + SFX, 'redeem (?:now|today|immediately)', 'last (?:date|day)', 'today', 'lapse' + SFX, 'खत्म', 'आज'),
      link: [URL_RE, /\S+\.apk(?![\p{L}\p{N}])/giu],
    },
    rules: [{ need: ['points', 'expire', 'link'], w: 0.78 }],
    why: {
      en: 'Fake "reward points" messages lead to pages or APK apps that steal card details and OTPs. Check points only in your bank\'s own app.',
      hi: 'नकली "रिवॉर्ड पॉइंट्स" मैसेज ऐसे पेज या APK ऐप पर ले जाते हैं जो कार्ड की जानकारी और ओटीपी चुराते हैं। पॉइंट्स सिर्फ़ अपने बैंक के ऐप में देखें।',
    },
    sources: ['rbi_beaware'],
  },
  {
    id: 'mistaken_transfer',
    name: { en: '"I sent money to you by mistake, please return it"', hi: '"गलती से आपको पैसे भेज दिए, वापस कर दो"' },
    cues: {
      mistake: cue('by mistake', 'mistakenly', 'wrongly', 'accidentally', 'wrong number', 'galti se', 'गलती से', 'गलत नंबर'),
      sent: cue('sent', 'transferred', 'credited', 'paid', 'bhej' + SFX, 'transfer (?:ho|kar)' + SFX, 'भेज' + SFX, 'ट्रांसफर', 'आ गए'),
      back: cue('return' + SFX, 'send (?:it )?back', 'refund' + SFX, 'wapas', 'vapas', 'lauta' + SFX, 'वापस', 'लौटा' + SFX),
    },
    rules: [{ need: ['mistake', 'sent', 'back'], w: 0.72 }],
    why: {
      en: 'Often no money was sent: the "credit" SMS is fake, or it is a collect request. Check your balance in your bank app. If money really came, let your bank reverse it; do not send it yourself.',
      hi: 'अक्सर कोई पैसा आया ही नहीं होता: "क्रेडिट" वाला SMS नकली होता है या वह कलेक्ट रिक्वेस्ट होती है। बैंक ऐप में बैलेंस देखें। अगर सच में पैसा आया है, तो बैंक से वापस करवाएँ; खुद न भेजें।',
    },
    sources: ['rbi_beaware'],
  },
  {
    id: 'govt_freebie',
    name: { en: 'Fake government scheme / free recharge', hi: 'नकली सरकारी योजना / फ़्री रिचार्ज' },
    cues: {
      govt: cue('pm[- ]?(?:kisan|awas|yojana|modi|scheme|ujjwala|mudra|svanidhi|vishwakarma|surya ghar)', 'pradhan ?mantri', 'modi', 'government', 'govt', 'sarkar' + SFX, 'yojana', 'scheme', 'ministry', 'प्रधानमंत्री', 'मोदी', 'सरकार' + SFX, 'योजना', 'मंत्रालय'),
      free: cue('free', 'muft', 'मुफ़्त', 'फ़्री', 'free (?:recharge|laptop|scooty|mobile|data|ration|gas|cylinder|bike|tablet)', '(?:' + AMOUNT + ') (?:will be )?(?:credited|transferred|milenge|मिलेंगे)', 'subsidy', 'सब्सिडी', 'bhatta', 'भत्ता', '(?:' + AMOUNT + ') (?:per month|a month|monthly|mahina|har mahine|प्रति माह|महीना)'),
      link: URL_RE,
    },
    unless: [/https?:\/\/(?:[a-z0-9-]+\.)*(?:gov\.in|nic\.in)(?:\/|\s|$)/iu],
    rules: [{ need: ['govt', 'free', 'link'], w: 0.75 }],
    why: {
      en: 'Real government schemes are announced on .gov.in or .nic.in websites and do not ask you to forward a message or apply through random links. PIB Fact Check debunks these regularly.',
      hi: 'असली सरकारी योजनाएँ .gov.in या .nic.in वेबसाइट पर घोषित होती हैं और मैसेज फ़ॉरवर्ड करने या अनजान लिंक से आवेदन करने को नहीं कहतीं। पीआईबी फ़ैक्ट चेक इन्हें बार-बार फ़र्ज़ी बताता है।',
    },
    sources: ['pib_factcheck'],
  },
  {
    id: 'gift_customs',
    name: { en: '"Gift from abroad stuck at customs, pay clearance"', hi: '"विदेश से गिफ़्ट कस्टम में रुका है, फ़ीस भरें"' },
    cues: {
      gift: cue('gift' + SFX, 'parcel', 'package', 'box', 'गिफ़्ट', 'तोहफ़ा', 'पार्सल'),
      customs: cue('customs?', 'clearance', 'duty', 'airport', 'कस्टम', 'एयरपोर्ट'),
      fee: cue('fee', 'charges?', 'pay', 'tax', '(?:' + AMOUNT + ')', 'शुल्क', 'फ़ीस'),
      abroad: cue('abroad', 'u\\.k\\.', 'usa', 'united states', 'london', 'canada', 'dubai', 'foreign', 'overseas', 'विदेश', 'लंदन'),
    },
    rules: [{ need: ['gift', 'customs', 'fee'], w: 0.78 }],
    why: {
      en: 'An online friend you have never met sends a "gift", then a fake customs officer asks for clearance fees. Customs does not collect duty through personal bank or UPI accounts.',
      hi: 'कोई ऑनलाइन दोस्त, जिससे आप कभी मिले नहीं, "गिफ़्ट" भेजता है, फिर नकली कस्टम अधिकारी क्लियरेंस फ़ीस माँगता है। कस्टम विभाग किसी निजी बैंक या UPI खाते में ड्यूटी नहीं लेता।',
    },
    sources: ['ncrp'],
  },
];

// ---------------------------------------------------------------- signals

const SHORTENERS = ['bit.ly', 'tinyurl.com', 'cutt.ly', 'rb.gy', 'is.gd', 't.ly', 'shorturl.at', 'goo.gl', 'ow.ly', 'tiny.cc', 's.id', 'v.gd', 'rebrand.ly', 'bitly.com', 'shorte.st', 'u.to', 'qr.ae', 'tny.im'];
const RISKY_TLDS = ['xyz', 'top', 'icu', 'click', 'buzz', 'live', 'shop', 'online', 'site', 'vip', 'cc', 'link', 'work', 'rest', 'monster', 'cyou', 'sbs', 'cfd', 'lol'];
// Brands that phishing links imitate, and the domains they really use.
export const BRANDS = {
  sbi: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in', 'sbicard.com', 'yonobusiness.sbi', 'sbi'],
  hdfc: ['hdfcbank.com', 'hdfc.bank.in', 'hdfc.com', 'hdfclife.com', 'hdfcergo.com'],
  icici: ['icicibank.com', 'icici.bank.in', 'icicidirect.com', 'iciciprulife.com', 'icicilombard.com'],
  axis: ['axisbank.com', 'axis.bank.in', 'axisbank.co.in'],
  kotak: ['kotak.com', 'kotak.bank.in', 'kotaksecurities.com'],
  pnb: ['pnbindia.in', 'pnb.bank.in', 'pnb.co.in'],
  paytm: ['paytm.com', 'paytm.in', 'paytmbank.com', 'paytmmoney.com'],
  phonepe: ['phonepe.com'],
  gpay: ['pay.google.com', 'google.com'],
  amazon: ['amazon.in', 'amazon.com', 'amzn.in', 'amzn.to', 'amazonpay.in'],
  flipkart: ['flipkart.com', 'fkrt.it', 'dl.flipkart.com'],
  indiapost: ['indiapost.gov.in'],
  incometax: ['incometax.gov.in', 'incometaxindia.gov.in'],
  epfo: ['epfindia.gov.in'],
  uidai: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'],
  aadhaar: ['uidai.gov.in', 'myaadhaar.uidai.gov.in'],
  npci: ['npci.org.in'],
  irctc: ['irctc.co.in'],
  echallan: ['parivahan.gov.in', 'echallan.parivahan.gov.in'],
  parivahan: ['parivahan.gov.in'],
  bses: ['bsesdelhi.com'],
  airtel: ['airtel.in', 'airtel.com'],
  jio: ['jio.com', 'jiomart.com', 'jiocinema.com', 'jiosaavn.com', 'jiohotstar.com'],
};


function hostOf(url) {
  const h = url.replace(/^[a-z]+:\/\//i, '').split(/[/?#:]/)[0].toLowerCase();
  return h.replace(/^www\./, '').replace(/\.$/, '');
}
const isOfficial = (host, domains) => domains.some((d) => host === d || host.endsWith('.' + d));

/** Every link in the text, sorted into link / short_link / ip_link / risky_tld / lookalike_link. */
export function linkFindings(text) {
  const out = {};
  const add = (id, h) => (out[id] ||= []).push(h);
  for (const m of text.matchAll(URL_RE)) {
    const t = m[0].replace(/[.,;:!?)\]}'"।]+$/u, '');
    if (!t.includes('.')) continue;
    const h = { start: m.index, end: m.index + t.length, text: t };
    const host = hostOf(t);
    add('link', h);
    if (SHORTENERS.includes(host)) add('short_link', h);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('ip_link', h);
    if (RISKY_TLDS.includes(host.split('.').pop())) add('risky_tld', h);
    const tokens = host.split(/[.-]/);
    for (const [brand, domains] of Object.entries(BRANDS)) {
      const named = brand.length <= 3 ? tokens.some((x) => x.startsWith(brand) || x.endsWith(brand)) : host.includes(brand);
      if (named && !isOfficial(host, domains)) {
        add('lookalike_link', { ...h, brand });
        break;
      }
    }
  }
  return out;
}

PATTERNS.push({
  id: 'fake_brand_link',
  name: { en: 'Link pretends to be your bank or app', hi: 'लिंक आपके बैंक या ऐप का होने का दिखावा करता है' },
  cues: {
    fake: (text) => linkFindings(text).lookalike_link || [],
    act: cue('verify' + SFX, 'log ?in', 'sign ?in', 'update' + SFX, 'confirm' + SFX, 'click' + SFX, 'redeem' + SFX, 'claim' + SFX, 'kyc', 'unlock' + SFX, 'reactivat' + SFX, 'refund' + SFX, 'expir' + SFX, 'क्लिक', 'अपडेट'),
    threat: C.threat,
  },
  covers: ['lookalike_link'],
  rules: [{ need: ['fake', 'act'], w: 0.85 }, { need: ['fake', 'threat'], w: 0.85 }],
  why: {
    en: 'The link uses a bank or company name, but it is not that company\'s real website. Fake login pages like this steal passwords, card numbers and OTPs. Open the official app yourself instead.',
    hi: 'लिंक में बैंक या कंपनी का नाम है, पर यह उसकी असली वेबसाइट नहीं है। ऐसे नकली लॉगिन पेज पासवर्ड, कार्ड नंबर और ओटीपी चुराते हैं। इसके बजाय खुद असली ऐप खोलें।',
  },
  sources: ['rbi_beaware', 'rbi_kehta_hai'],
});

export const SIGNALS = [
  { id: 'secrecy', w: 0.35, re: [C.secrecy], label: { en: 'Asks you to keep it secret', hi: 'बात छुपाने को कह रहा है' } },
  { id: 'otp_request', w: 0.6, re: OTP_REQUEST, unless: [DELIVERY_OTP], label: { en: 'Asks for an OTP', hi: 'ओटीपी माँग रहा है' } },
  { id: 'secret_request', w: 0.55, re: SECRET_REQUEST, label: { en: 'Asks for PIN, CVV or password', hi: 'पिन, सीवीवी या पासवर्ड माँग रहा है' } },
  { id: 'apk', w: 0.55, re: [/[^\s/]+\.apk(?![\p{L}\p{N}])/giu, cue('apk (?:file|download|app)', 'download (?:this|the|our) (?:app|apk|application) (?:from|using|via) (?:this|the) link')], label: { en: 'Asks you to install an app file (.apk)', hi: 'ऐप फ़ाइल (.apk) इंस्टॉल करवा रहा है' } },
  { id: 'threat', w: 0.18, re: [C.threat, C.legal], label: { en: 'Threat: block, cut, arrest or penalty', hi: 'धमकी: बंद, कटौती, गिरफ्तारी या जुर्माना' } },
  { id: 'urgency', w: 0.15, re: [C.urgency], label: { en: 'Creates a rush', hi: 'जल्दबाज़ी करवा रहा है' } },
  { id: 'authority', w: 0.12, re: [C.authority], label: { en: 'Claims to be an official body', hi: 'सरकारी या अधिकारी होने का दावा' } },
  { id: 'pay_request', w: 0.2, re: [C.pay], label: { en: 'Asks you to pay or transfer money', hi: 'पैसे भेजने या भुगतान करने को कह रहा है' } },
  { id: 'contact_number', w: 0.08, re: [C.contact], label: { en: 'Asks you to call or message a mobile number', hi: 'किसी मोबाइल नंबर पर कॉल या मैसेज करने को कह रहा है' } },
  // Link signals are computed in analyze.js from URL_RE: link, short_link, lookalike_link, risky_tld, ip_link.
];

export const LINK_SIGNALS = {
  link: { w: 0.08, label: { en: 'Contains a link', hi: 'लिंक है' } },
  short_link: { w: 0.25, label: { en: 'Short link hides where it goes', hi: 'छोटा लिंक असली पता छुपाता है' } },
  lookalike_link: { w: 0.6, label: { en: 'Link uses a bank or brand name but is not its real website', hi: 'लिंक में बैंक या कंपनी का नाम है पर वह उसकी असली वेबसाइट नहीं है' } },
  risky_tld: { w: 0.25, label: { en: 'Link ends in a domain often used by scams', hi: 'लिंक ऐसे डोमेन पर है जो ठगी में अक्सर इस्तेमाल होता है' } },
  ip_link: { w: 0.4, label: { en: 'Link is a bare IP address', hi: 'लिंक सिर्फ़ IP एड्रेस है' } },
  hidden_chars: { w: 0.3, label: { en: 'Contains hidden characters (used to dodge spam filters)', hi: 'छुपे हुए अक्षर हैं (स्पैम फ़िल्टर से बचने के लिए)' } },
};

export { SHORTENERS, RISKY_TLDS };
