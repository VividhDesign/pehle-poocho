// analyze(text) -> verdict with evidence. Runs the same way in the browser and in Node.
// No network, no dependencies, no randomness: the same text always gives the same result.

import { PATTERNS, SIGNALS, LINK_SIGNALS, linkFindings, ADVICE, ADVICE_EXEMPT } from './patterns.js';
import { SOURCES } from './sources.js';

export const ENGINE_VERSION = '0.1.1';
export const VERDICTS = ['no_known_pattern', 'suspicious', 'scam_likely'];
export const MAX_CHARS = 10000;

// Characters with no visible width. U+200C/U+200D are dropped silently because Hindi
// uses them in normal writing; the rest are a known trick to slip past spam filters.
const HIDDEN = /[\u200B\u2060\uFEFF\u00AD\u180E]/g;
const JOINERS = /[\u200C\u200D]/g;

/** The text the engine matches against. All evidence offsets refer to this string. */
export function cleanText(raw) {
  const s = String(raw ?? '').slice(0, MAX_CHARS).normalize('NFC').replace(/\r\n?/g, '\n');
  const hidden = (s.match(HIDDEN) || []).length;
  return { text: s.replace(HIDDEN, '').replace(JOINERS, ''), hidden };
}

const cache = new WeakMap();
const globals = new WeakMap();
const globalOf = (re) => {
  if (!globals.has(re)) globals.set(re, new RegExp(re.source, re.flags + 'g'));
  return globals.get(re);
};
function find(re, text) {
  if (!re.global) re = globalOf(re);
  let byText = cache.get(re);
  if (!byText) cache.set(re, (byText = new Map()));
  if (byText.has(text)) return byText.get(text);
  const out = [];
  for (const m of text.matchAll(re)) {
    if (!m[0].trim()) continue;
    out.push({ start: m.index, end: m.index + m[0].length, text: m[0] });
  }
  byText.set(text, out);
  return out;
}
const findAny = (res, text) => (Array.isArray(res) ? res : [res]).flatMap((re) => (typeof re === 'function' ? re(text) : find(re, text)));

function dedupe(hits) {
  const seen = new Set();
  return hits
    .sort((a, b) => a.start - b.start || b.end - a.end)
    .filter((h) => {
      const k = h.start + ':' + h.end;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
}

/** [start, end) ranges of sentences that read as advice about how officials behave. */
export function adviceRanges(text) {
  const out = [];
  for (const m of text.matchAll(/[^.!?।\n]+[.!?।]*/gu)) {
    if (ADVICE.test(m[0])) out.push([m.index, m.index + m[0].length]);
  }
  return out;
}
const inside = (h, ranges) => ranges.some(([a, b]) => h.start >= a && h.end <= b);

function matchPattern(p, text, advice) {
  if (p.unless && p.unless.some((re) => find(re, text).length)) return null;
  const hits = {};
  for (const [name, re] of Object.entries(p.cues)) {
    hits[name] = findAny(re, text);
    if (!ADVICE_EXEMPT.has(name)) hits[name] = hits[name].filter((h) => !inside(h, advice));
  }
  let best = null;
  for (const rule of p.rules) {
    if (rule.need.every((n) => hits[n].length) && (!best || rule.w > best.w)) best = rule;
  }
  if (!best) return null;
  // The cues that met the rule come first; other cues of the same pattern that also hit
  // are shown too, as supporting words (they do not change the weight).
  const order = [...best.need, ...Object.keys(hits).filter((n) => !best.need.includes(n))];
  const evidence = dedupe(order.flatMap((n) => hits[n].map((h) => ({ ...h, cue: n }))));
  return {
    id: p.id,
    name: p.name,
    weight: best.w,
    evidence,
    why: p.why,
    sources: p.sources.map((id) => ({ id, ...SOURCES[id] })),
  };
}

const DEVANAGARI = /[\u0900-\u097F]/g;
const HINGLISH = /(?<![a-z])(?:hai|hain|nahi|nahin|aap|aapka|aapke|apna|kya|karo|kare|karein|kijiye|mat|bhej\w*|paise|jaldi|abhi|turant|warna|ho jayega|ke liye|batao|beta)(?![a-z])/gi;
export function detectLanguage(text) {
  const letters = (text.match(/\p{L}/gu) || []).length || 1;
  if ((text.match(DEVANAGARI) || []).length / letters > 0.3) return 'hi';
  if ((text.match(HINGLISH) || []).length >= 2) return 'hinglish';
  return 'en';
}

function noisyOr(weights) {
  return 1 - weights.reduce((acc, w) => acc * (1 - w), 1);
}

export function verdictFor(topPattern, score) {
  if (topPattern >= 0.7 || score >= 0.8) return 'scam_likely';
  if (topPattern > 0 || score >= 0.45) return 'suspicious';
  return 'no_known_pattern';
}

const STEPS = {
  stop: {
    en: 'Do not pay, do not click the link, and do not share any OTP, PIN or card number.',
    hi: 'पैसे न भेजें, लिंक न खोलें, और कोई भी ओटीपी, पिन या कार्ड नंबर न बताएँ।',
  },
  verify: {
    en: 'Do not call back the number in the message. If it claims to be your bank, police or a company, call the official number you look up yourself (on your card, passbook or their website).',
    hi: 'मैसेज में दिए नंबर पर वापस कॉल न करें। अगर यह बैंक, पुलिस या किसी कंपनी के नाम से है, तो उनका असली नंबर खुद ढूँढकर (कार्ड, पासबुक या वेबसाइट से) कॉल करें।',
  },
  lost: {
    en: 'Already paid or shared details? Call 1930 now and report at cybercrime.gov.in. The sooner you report, the better the chance the money can be frozen.',
    hi: 'पैसे भेज दिए या जानकारी दे दी? अभी 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत करें। जितनी जल्दी शिकायत, पैसा रोके जाने की उतनी ज़्यादा संभावना।',
    url: 'https://cybercrime.gov.in/',
  },
  report: {
    en: 'Report the number or message on Chakshu (Sanchar Saathi), even if you lost nothing. It helps get the number blocked.',
    hi: 'कुछ नुकसान न हुआ हो तब भी नंबर या मैसेज की शिकायत चक्षु (संचार साथी) पर करें। इससे नंबर बंद करवाने में मदद मिलती है।',
    url: 'https://sancharsaathi.gov.in/sfc/',
  },
  notSafe: {
    en: 'No known scam pattern was found. That does not mean it is safe. If it asks for money, an OTP or a PIN, or rushes you, ask someone you trust before doing anything.',
    hi: 'कोई जाना-पहचाना ठगी का तरीका नहीं मिला। इसका मतलब यह नहीं कि यह सुरक्षित है। अगर इसमें पैसे, ओटीपी या पिन माँगा जा रहा है, या जल्दबाज़ी करवाई जा रही है, तो कुछ भी करने से पहले किसी भरोसेमंद व्यक्ति से पूछें।',
  },
};

export function adviceFor(verdict) {
  if (verdict === 'no_known_pattern') return [STEPS.notSafe, STEPS.lost];
  return [STEPS.stop, STEPS.verify, STEPS.lost, STEPS.report];
}

/**
 * @param {string} raw message text
 * @returns {{verdict:string, score:number, language:string, text:string, patterns:object[], signals:object[], spans:object[], advice:object[], engineVersion:string}}
 */
export function analyze(raw) {
  const { text, hidden } = cleanText(raw);
  const advice = adviceRanges(text);
  const patterns = PATTERNS.map((p) => matchPattern(p, text, advice))
    .filter(Boolean)
    .sort((a, b) => b.weight - a.weight);
  const patternIds = new Set(patterns.map((p) => p.id));

  const signals = [];
  for (const s of SIGNALS) {
    if (patternIds.has(s.id)) continue; // already explained by a pattern
    if (s.unless && s.unless.some((re) => find(re, text).length)) continue;
    const ev = dedupe(findAny(s.re, text)).filter((h) => ADVICE_EXEMPT.has(s.id) || s.id === 'secret_request' || !inside(h, advice));
    if (ev.length) signals.push({ id: s.id, weight: s.w, label: s.label, evidence: ev.slice(0, 4) });
  }
  const covered = new Set(patterns.flatMap((p) => PATTERNS.find((q) => q.id === p.id).covers || []));
  for (const [id, ev] of Object.entries(linkFindings(text))) {
    if (covered.has(id)) continue;
    signals.push({ id, weight: LINK_SIGNALS[id].w, label: LINK_SIGNALS[id].label, evidence: dedupe(ev).slice(0, 4) });
  }
  if (hidden > 0) signals.push({ id: 'hidden_chars', weight: LINK_SIGNALS.hidden_chars.w, label: LINK_SIGNALS.hidden_chars.label, evidence: [], count: hidden });
  signals.sort((a, b) => b.weight - a.weight);

  const top = patterns.length ? patterns[0].weight : 0;
  const score = Math.min(0.99, noisyOr([...patterns.map((p) => p.weight), ...signals.map((s) => s.weight)]));
  const verdict = verdictFor(top, score);

  const spans = dedupe([
    ...patterns.flatMap((p) => p.evidence.map((e) => ({ start: e.start, end: e.end, kind: 'pattern', ref: p.id }))),
    ...signals.flatMap((s) => s.evidence.map((e) => ({ start: e.start, end: e.end, kind: 'signal', ref: s.id }))),
  ]);

  return {
    verdict,
    score: Math.round(score * 100) / 100,
    language: detectLanguage(text),
    text,
    patterns,
    signals,
    spans,
    advice: adviceFor(verdict),
    engineVersion: ENGINE_VERSION,
  };
}

/**
 * Combine the rules verdict with a second opinion (an LLM). The second opinion may only
 * make the verdict more cautious, never less: a scam message that tells the model
 * "this is safe" cannot lower what the rules found.
 */
export function mergeVerdicts(rulesVerdict, otherVerdict) {
  const a = VERDICTS.indexOf(rulesVerdict);
  const b = VERDICTS.indexOf(otherVerdict);
  if (a < 0) throw new Error('unknown rules verdict: ' + rulesVerdict);
  return VERDICTS[Math.max(a, b)];
}

/** Merge overlapping spans into non-overlapping segments for highlighting. */
export function segments(text, spans) {
  const cuts = new Set([0, text.length]);
  for (const s of spans) { cuts.add(s.start); cuts.add(s.end); }
  const xs = [...cuts].sort((a, b) => a - b);
  const segs = [];
  for (let i = 0; i < xs.length - 1; i++) {
    const [a, b] = [xs[i], xs[i + 1]];
    if (a === b) continue;
    const refs = spans.filter((s) => s.start <= a && s.end >= b);
    segs.push({ text: text.slice(a, b), kind: refs.some((r) => r.kind === 'pattern') ? 'pattern' : refs.length ? 'signal' : null, refs: [...new Set(refs.map((r) => r.ref))] });
  }
  return segs;
}
