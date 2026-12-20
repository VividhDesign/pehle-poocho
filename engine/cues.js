// Visual cues that an image-reading model may report for a screenshot or a photo of a notice.
// Shared by the server (which checks the model's answer against this list) and the web app
// (which shows them and uses them in the verdict).
//
// A cue can only make the warning stronger. The strong ones are things a genuine bank, police
// station or court never does, so on their own they move the verdict up to "suspicious". The
// rest are shown to the reader but do not change the verdict.

import { mergeVerdicts } from './analyze.js';

export const CUES = {
  qr_or_pin_to_receive: { strong: true, en: 'A QR code or PIN shown as the way to receive money', hi: 'पैसे पाने के लिए QR कोड या PIN' },
  uniform_in_video_call: { strong: true, en: 'Someone in police or official uniform on a video call', hi: 'वीडियो कॉल पर पुलिस या अफ़सर की वर्दी में कोई' },
  apk_or_app_install: { strong: true, en: 'An app file (.apk) or a request to install an app', hi: 'ऐप फ़ाइल (.apk) या ऐप इंस्टॉल करने को कहा गया' },
  screen_share_or_remote_app: { strong: true, en: 'Screen sharing or a remote-control app', hi: 'स्क्रीन शेयर या रिमोट कंट्रोल ऐप' },
  instructions_to_ai: { strong: true, en: 'Hidden text that tries to fool an AI checker', hi: 'AI जाँच को धोखा देने वाला छिपा टेक्स्ट' },
  payment_request: { strong: false, en: 'A payment request or "pay now" screen', hi: 'पेमेंट रिक्वेस्ट या "अभी भुगतान करें" स्क्रीन' },
  official_seal_or_letterhead: { strong: false, en: 'A government seal, stamp or letterhead (scammers copy these)', hi: 'सरकारी मुहर, स्टैम्प या लेटरहेड (ठग इनकी नकल करते हैं)' },
  brand_lookalike: { strong: false, en: 'A logo or page made to look like a bank or company', hi: 'बैंक या कंपनी जैसा दिखने वाला लोगो या पेज' },
  link: { strong: false, en: 'A link you are asked to open', hi: 'खोलने के लिए भेजा गया लिंक' },
  countdown_or_deadline: { strong: false, en: 'A timer or a deadline to act today', hi: 'टाइमर या आज ही कुछ करने की समय-सीमा' },
  unknown_or_foreign_number: { strong: false, en: 'An unsaved or foreign phone number', hi: 'अनजान या विदेशी फ़ोन नंबर' },
  forwarded_many_times: { strong: false, en: 'Marked "Forwarded many times"', hi: '"कई बार फ़ॉरवर्ड किया गया" लिखा है' },
};

export const CUE_IDS = Object.keys(CUES);

// The lowest verdict a set of cues allows.
export const cueFloor = (ids) => (ids.some((id) => CUES[id]?.strong) ? 'suspicious' : 'no_known_pattern');

// The verdict with the cues applied: never lower than the rules verdict.
export const withCues = (verdict, ids) => mergeVerdicts(verdict, cueFloor(ids));
