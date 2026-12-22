// One phone call: Twilio ConversationRelay messages in, spoken replies out.
// The rules engine answers first and alone decides the floor of the verdict;
// the optional AI explanation is spoken after it and can only raise the verdict.
import { analyze, mergeVerdicts, MAX_CHARS } from '../engine/analyze.js';
import { LANGS } from './twilio.js';
import { heard, intentOf, DIGITS, SAY, verdictReply, findingsKey } from './words.js';

const MAX_TURNS = 40;

/** Rough time to speak `text`, so we wait before hanging up or nudging. */
const speakMs = (text) => 1200 + text.length * 70;

/**
 * @param {object} o
 * @param {(msg:object)=>void} o.send            sends one JSON message to Twilio
 * @param {(text:string, rules:object, lang:string, signal:AbortSignal)=>Promise<{verdict?:string, explanation?:string}|null>} [o.explain]
 * @param {(event:string, data?:object)=>void} [o.log]  never receives transcripts or phone numbers
 * @param {number} [o.silenceMs] nudge after this much silence beyond the time it takes to speak
 * @param {number} [o.maxCallMs]
 */
export function createSession({ send, explain = null, log = () => {}, silenceMs = 20000, maxCallMs = 12 * 60000 }) {
  let lang = 'en';
  let buffer = '';
  let last = null; // last analysis spoken
  let lastSpoken = [];
  let turns = 0;
  let gen = 0; // bumps on every new turn or interruption; stale AI answers are dropped
  let pending = null;
  let ended = false;
  let silenceTimer = null;
  let nudged = false;
  const callTimer = setTimeout(() => finish('time limit'), maxCallMs);
  callTimer.unref?.();

  function speak(sentences, { done = true, as = lang } = {}) {
    if (ended) return;
    const list = [].concat(sentences).filter(Boolean);
    list.forEach((s, i) => send({ type: 'text', token: s + ' ', last: done && i === list.length - 1, lang: LANGS[as] }));
    if (done) armSilence(list.join(' '));
  }

  function armSilence(spoken) {
    clearTimeout(silenceTimer);
    silenceTimer = setTimeout(() => {
      if (!nudged) {
        nudged = true;
        speak(SAY.nudge[lang]);
      } else finish('silence');
    }, speakMs(spoken) + silenceMs);
    silenceTimer.unref?.();
  }

  function finish(reason) {
    if (ended) return;
    speak(SAY.bye[lang]);
    ended = true;
    clearTimeout(silenceTimer);
    clearTimeout(callTimer);
    pending?.abort();
    log('end', { reason, turns });
    const t = setTimeout(() => send({ type: 'end', handoffData: JSON.stringify({ reason }) }), speakMs(SAY.bye[lang]));
    t.unref?.();
  }

  function switchTo(next) {
    lang = next;
    send({ type: 'language', ttsLanguage: LANGS[next], transcriptionLanguage: LANGS[next] });
    speak(SAY.switched[next]);
  }

  async function check(utterance) {
    const candidate = (buffer ? buffer + '\n' : '') + utterance;
    buffer = candidate.length > MAX_CHARS ? candidate.slice(-MAX_CHARS) : candidate;
    const a = analyze(buffer);
    const g = ++gen;
    pending?.abort();
    if (last && findingsKey(a) === findingsKey(last)) {
      lastSpoken = [SAY.noChange[lang], SAY.verdict[a.verdict][lang], SAY.next[lang]];
      return speak(lastSpoken);
    }
    last = a;
    const said = verdictReply(a, lang);
    lastSpoken = [...said];
    log('verdict', { verdict: a.verdict, patterns: a.patterns.map((p) => p.id), lang });
    if (!explain) {
      lastSpoken.push(SAY.next[lang]);
      return speak(lastSpoken);
    }
    speak(said, { done: false });
    const ac = new AbortController();
    pending = ac;
    let ai = null;
    try {
      ai = await explain(buffer, a, lang, ac.signal);
    } catch (e) {
      if (!ac.signal.aborted) log('ai_error', { message: String(e.message || e).slice(0, 80) });
    }
    if (pending === ac) pending = null;
    if (g !== gen || ended) return; // the caller moved on
    const extra = [];
    if (ai?.verdict && mergeVerdicts(a.verdict, ai.verdict) !== a.verdict && a.verdict === 'no_known_pattern') {
      extra.push(SAY.raised[lang], SAY.steps[lang]);
    }
    if (ai?.explanation) extra.push(SAY.inPlainWords[lang] + ai.explanation);
    extra.push(SAY.next[lang]);
    lastSpoken.push(...extra);
    speak(extra);
  }

  function onIntent(intent) {
    gen++;
    pending?.abort();
    switch (intent) {
      case 'bye':
        return finish('caller');
      case 'hindi':
        return lang === 'hi' ? speak(SAY.switched.hi) : switchTo('hi');
      case 'english':
        return lang === 'en' ? speak(SAY.switched.en) : switchTo('en');
      case 'new':
        buffer = '';
        last = null;
        return speak(SAY.cleared[lang]);
      case 'lost':
        return speak([SAY.lost[lang], SAY.next[lang]]);
      case 'steps':
        if (!last) return speak([SAY.steps[lang], SAY.next[lang]]);
        return speak([last.verdict === 'no_known_pattern' ? SAY.stepsQuiet[lang] : SAY.steps[lang], SAY.next[lang]]);
      case 'repeat':
        return speak(lastSpoken.length ? lastSpoken : SAY.nothingYet[lang]);
      case 'help':
        return speak(SAY.help[lang]);
    }
  }

  async function onPrompt(raw) {
    nudged = false;
    const text = heard(raw);
    if (!text) return speak(SAY.sorry[lang]);
    if (++turns > MAX_TURNS) return finish('turn limit');
    const intent = intentOf(text);
    // A short utterance that the engine flags on its own is message text, not a request:
    // "I sent money to you by mistake" is a scam line, not the caller saying they paid.
    if (intent && !['bye', 'new', 'hindi', 'english'].includes(intent) && analyze(text).patterns.length) return check(text);
    if (intent) return onIntent(intent);
    return check(text);
  }

  return {
    get lang() {
      return lang;
    },
    async handle(msg) {
      if (ended || !msg || typeof msg !== 'object') return;
      switch (msg.type) {
        case 'setup': {
          const asked = msg.customParameters?.lang;
          // without a lang parameter (a hand-written TwiML Bin), Indian numbers start in Hindi
          const party = String((String(msg.direction || '').startsWith('outbound') ? msg.to : msg.from) || '');
          lang = asked === 'hi' || asked === 'en' ? asked : party.startsWith('+91') ? 'hi' : 'en';
          log('setup', { lang });
          const other = lang === 'hi' ? 'en' : 'hi';
          speak(SAY.greeting[lang]);
          lastSpoken = [SAY.greeting[lang]];
          // the switch hint is spoken in the other language, as its own turn
          speak(SAY.otherLanguage[other], { as: other });
          return armSilence(SAY.greeting[lang] + SAY.otherLanguage[other]);
        }
        case 'prompt':
          if (msg.last === false) return; // only act on final transcripts
          return onPrompt(String(msg.voicePrompt || ''));
        case 'dtmf': {
          nudged = false;
          const intent = DIGITS[msg.digit];
          return intent ? onIntent(intent) : undefined;
        }
        case 'interrupt':
          gen++;
          pending?.abort();
          return;
        case 'error':
          log('twilio_error', { description: String(msg.description || '').slice(0, 200) });
          return;
        default:
          return; // info and anything newer
      }
    },
    close() {
      ended = true;
      clearTimeout(silenceTimer);
      clearTimeout(callTimer);
      pending?.abort();
    },
  };
}
