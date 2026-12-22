# Pehle Poocho (पहले पूछो, "ask first")

Got a scary or tempting message? Paste it here before you pay, click or call back.

Pehle Poocho checks a message, or a screenshot of one, for the tricks used in the scams Indian families get most: fake "digital arrest" calls, KYC and electricity-cut threats, OTP and UPI-PIN requests, task-job and trading-group scams, "your son is at the police station", and more. It answers in Hindi or English, underlines the exact words that gave the message away, and links to the government advisory that describes the trick.

**Live:** https://vividhdesign.github.io/pehle-poocho/

![The checker underlining the words in a Hinglish "electricity will be cut" message](docs/screenshot-result.jpg)

## What it does

- **Shows its evidence.** Every warning quotes the words that matched and cites the official advisory (MHA, RBI, TRAI, Sanchar Saathi, SEBI, PIB Fact Check, Income Tax Department).
- **Never says "safe".** There are three answers: *looks like a known scam*, *be careful*, and *no known trick found*. The last one still says that this does not mean the message is safe.
- **Hindi, English and Hinglish.** The rules match Devanagari with or without nukta, romanised Hindi, and common SMS spellings.
- **Reads screenshots.** OCR for Hindi and English runs in the browser ([tesseract.js](https://github.com/naptha/tesseract.js)); you can check and fix the text before it is checked.
- **Tells you what to do next.** Call 1930, report at cybercrime.gov.in, report the number on Chakshu, and a button to warn family on WhatsApp.
- **Private by default.** The check runs on your phone. Nothing is sent anywhere unless you tap "Explain in simple words".

## How it works

```
message ─► clean text (hidden characters, Unicode forms)
        ─► 24 scam patterns, each a set of cues + rules       ─► verdict + quoted evidence + sources
        ─► 9 general warning signs (urgency, secrecy, links…)
        └► optional: LLM explanation  ──► can raise the verdict, never lower it
```

- **Rules, not a black box.** Each pattern in [`engine/patterns.js`](engine/patterns.js) is written from an official advisory. A pattern fires only when its cues occur together: a "digital arrest" fires on that phrase itself, or on an authority (CBI, police, customs…) *and* a legal threat *and* a video call, a demand for secrecy or a demand for money. Scores combine as a noisy-OR.
- **Advice is not a scam.** Sentences that warn ("the bank never asks for your OTP", "डिजिटल अरेस्ट जैसी कोई चीज़ नहीं होती") are recognised, so awareness messages are not flagged. Secrecy demands and OTP requests still count, even inside such sentences, because scammers quote safety advice too.
- **The AI is optional and boxed in.** `POST /api/explain` re-runs the rules on the server, sends the message to an LLM as quoted, untrusted data, and keeps the higher of the two verdicts. The server removes from the AI's answer any phone number or link other than 1930 and cybercrime.gov.in, so a message cannot make the AI tell people to call the scammer. The model is `openai/gpt-oss-120b` on Groq; any OpenAI-compatible API works.
- **No dependencies.** The engine is plain JavaScript that runs unchanged in the browser and in Node.

## How accurate is it?

All test messages are synthetic: written for this project from scam scripts described in advisories and news reports, not collected from victims. Treat these numbers as a sanity check, not a measure of real-world accuracy.

"Flagged" means *known scam* or *be careful*. The held-out sets were written after the rules and run once before any fix; those first runs are the honest estimate.

| Set | Messages | Scams flagged, first run | Real messages flagged, first run | After fixing the misses |
|---|---|---|---|---|
| [`cases.json`](eval/cases.json) | 50 scam, 26 real | used for writing the rules | | 50/50, 0/26 |
| [`holdout.json`](eval/holdout.json) | 24 scam, 12 real | 19/24 (79%) | 1/12 | 24/24, 0/12 |
| [`holdout2.json`](eval/holdout2.json) | 28 scam, 12 real | **24/28 (86%)** | **2/12** | 28/28, 0/12 |

The second held-out set is deliberately hard: SMS-speak, scams that quote safety advice, forwarded awareness posts, and real messages that sound alarming (NetBanking blocked after wrong password attempts, a grandparent in hospital, an e-challan on parivahan.gov.in). What it missed on the first run, and what changed, is in [`eval/RESULTS.md`](eval/RESULTS.md).

## Status

| Part | State |
|---|---|
| Rules engine: 24 patterns, 9 signals, Hindi/English/Hinglish | Done, 19 tests |
| Web app: check, highlight, sources, next steps, WhatsApp share | Done |
| Screenshot OCR (Hindi + English) | Done; first use downloads about 6 MB, and it is slow on old phones |
| AI explanation with injection guard | Done; free-tier API, so it may be busy |
| Real-message evaluation | Not done. Needs consented, anonymised messages |
| Phone line (Twilio ConversationRelay), Hindi + English | Built and tested locally, 12 tests; needs a Twilio number to go live |
| Voice notes, other Indian languages | Not started |

## Phone line

Not everyone can copy a message into a web page. The phone line lets someone call, read the message out (or describe the call they got) in Hindi or English, and hear back:

1. whether it looks like a known scam, and which trick it is;
2. the words that gave it away;
3. what to do now: don't pay or share any code, don't call back, and if money is gone call 1930 and report at cybercrime.gov.in.

How a call works:

```
caller ──phone──▶ Twilio ──POST /voice──▶ voice/server.js ── TwiML <Connect><ConversationRelay>
                     │                                             │
                     └──── speech-to-text / text-to-speech ◀──WebSocket /relay──▶ session.js
                                                                    │
                                     engine/analyze.js (rules) ─────┤  spoken answer, at once
                                     LLM (optional, guarded)  ──────┘  one plain sentence, after
```

- Twilio [ConversationRelay](https://www.twilio.com/docs/voice/conversationrelay) does the speech recognition (Deepgram) and the voice (ElevenLabs), for `hi-IN` and `en-IN`. Callers from +91 numbers start in Hindi, others in English. Press 1 for Hindi, 2 for English, at any time.
- The same rules engine as the web app decides the verdict and finds the give-away words. The transcript is cleaned up first ("sbi dot kyc dash update dot com" becomes `sbi.kyc-update.com`, "O T P" becomes `OTP`), so links and codes are still caught.
- If `LLM_API_KEY` is set, one short explanation in the caller's language follows the rules answer. It gets the same injection guard as the web app, any phone number or link in it is removed, and it can only make the verdict stricter, never safer. If the caller talks over it, it is dropped.
- Callers can say "repeat", "what should I do", "I already paid" / "maine paise bhej diye", "new message", "Hindi" or "bye", or press 9 (steps), 0 (repeat), * (new message), # (end).
- Nothing is stored: no transcripts and no phone numbers are logged.

Run it without a phone (Node 22+):

```bash
npm run start:voice              # http://localhost:8788
node voice/try.js hi             # in another terminal: type what a caller would say
```

To put it on a real number: deploy it (it is a plain Node web service), set `PUBLIC_URL` to its https address and `TWILIO_AUTH_TOKEN` (requests without a valid Twilio signature are then refused), and set your Twilio number's "A call comes in" webhook to `https://<your host>/voice`. ConversationRelay needs a paid (upgraded) Twilio account and the AI/ML features addendum accepted under Voice > Settings. Optional: `TWILIO_ACCOUNT_SID`, `TWILIO_NUMBER` and `CALL_PASSCODE` turn on `/call`, a page that asks the line to ring you.

On a host that sleeps when idle (such as Render's free plan, which can take longer to wake than Twilio's 15-second webhook limit), set `KEEP_AWAKE_FROM` and `KEEP_AWAKE_UNTIL` (UTC dates, for example `2027-02-04` and `2027-02-16`): between them the server requests its own `/healthz` every 10 minutes. As a second guard, set the number's "Primary handler fails" to a TwiML Bin that asks the caller to hold, pauses, and redirects to `/voice` again.

## Limits

- It knows the tricks it has rules for. A new kind of scam, or a polite message with a malicious link and nothing else, can get *no known trick found*.
- It cannot check whether a phone number, UPI ID or link really belongs to who it claims. It only flags lookalike bank domains.
- OCR makes mistakes on blurry or stylised screenshots; check the text before relying on the result.
- It is not a government service.

## Run it yourself

Node 22 or newer, nothing to install.

```bash
npm start            # http://localhost:8787 (rules only)
npm run start:voice  # the phone line, http://localhost:8788
npm test             # unit tests + all eval sets
node eval/run.js eval/holdout2.json --verbose
```

For the AI explanation, set `LLM_API_KEY` (a Groq key, or `LLM_BASE_URL` and `LLM_MODEL` for another OpenAI-compatible API). `ALLOWED_ORIGINS`, `RATE_PER_MINUTE` and `DAILY_CAP` control who may call it and how often.

```
engine/   rules engine (patterns.js, analyze.js, sources.js), no dependencies
web/      the page: plain HTML, CSS and ES modules
server/   static files + POST /api/explain, no dependencies
voice/    the phone line: Twilio webhook + ConversationRelay WebSocket, no dependencies
eval/     labeled synthetic messages and the scorer
test/     node:test unit tests
```

## If you got a scam message

Do not pay, click or share any code. If you already lost money, call **1930** at once (the sooner, the better the chance of freezing it) and report at [cybercrime.gov.in](https://cybercrime.gov.in). Report the number on [Chakshu](https://sancharsaathi.gov.in/sfc/).

## License

[MIT](LICENSE)
