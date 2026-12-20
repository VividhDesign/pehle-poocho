// Runs the rules engine over labeled messages and prints how often it is right.
//
//   node eval/run.js                 # tuning set (eval/cases.json)
//   node eval/run.js eval/holdout.json
//   node eval/run.js --verbose       # also print every miss
//
// "scam caught" = scam message got scam_likely or suspicious.
// "false alarm" = legit message got scam_likely or suspicious.

import { readFileSync } from 'node:fs';
import { analyze } from '../engine/analyze.js';

const args = process.argv.slice(2);
const verbose = args.includes('--verbose');
const json = args.includes('--json');
const file = args.find((a) => !a.startsWith('--')) || new URL('./cases.json', import.meta.url);
const cases = JSON.parse(readFileSync(file, 'utf8'));

const pct = (a, b) => (b ? ((100 * a) / b).toFixed(1) + '%' : 'n/a');
const flagged = (v) => v !== 'no_known_pattern';

const rows = cases.map((c) => ({ ...c, got: analyze(c.text) }));
const scams = rows.filter((r) => r.label === 'scam');
const legit = rows.filter((r) => r.label === 'legit');

const caught = scams.filter((r) => flagged(r.got.verdict));
const strong = scams.filter((r) => r.got.verdict === 'scam_likely');
const falseAlarms = legit.filter((r) => flagged(r.got.verdict));
const allStrong = rows.filter((r) => r.got.verdict === 'scam_likely');
const strongRight = allStrong.filter((r) => r.label === 'scam');

const summary = {
  file: String(file).replace(/^.*\/eval\//, 'eval/'),
  cases: rows.length,
  scam: scams.length,
  legit: legit.length,
  scamCaught: caught.length,
  scamLikely: strong.length,
  falseAlarms: falseAlarms.length,
  scamLikelyPrecision: allStrong.length ? strongRight.length / allStrong.length : null,
};

if (json) {
  console.log(JSON.stringify(summary, null, 2));
} else {
  console.log(`\n${summary.file}: ${rows.length} messages (${scams.length} scam, ${legit.length} legit)\n`);
  console.log(`  scams flagged (scam_likely or suspicious)  ${caught.length}/${scams.length}  ${pct(caught.length, scams.length)}`);
  console.log(`  scams marked scam_likely                   ${strong.length}/${scams.length}  ${pct(strong.length, scams.length)}`);
  console.log(`  legit messages flagged (false alarms)      ${falseAlarms.length}/${legit.length}  ${pct(falseAlarms.length, legit.length)}`);
  console.log(`  scam_likely that were really scams         ${strongRight.length}/${allStrong.length}  ${pct(strongRight.length, allStrong.length)}`);

  const byLang = {};
  for (const r of scams) {
    const b = (byLang[r.lang] ||= { n: 0, ok: 0 });
    b.n++;
    if (flagged(r.got.verdict)) b.ok++;
  }
  console.log('\n  scams flagged, by language:');
  for (const [lang, b] of Object.entries(byLang)) console.log(`    ${lang.padEnd(9)} ${b.ok}/${b.n}`);

  const misses = [...scams.filter((r) => !flagged(r.got.verdict)), ...falseAlarms];
  if (misses.length) {
    console.log('\n  misses:');
    for (const r of misses) {
      const what = r.label === 'scam' ? 'MISSED SCAM' : 'FALSE ALARM';
      console.log(`    ${what}  ${r.id}  -> ${r.got.verdict}  [${r.got.patterns.map((p) => p.id).concat(r.got.signals.map((s) => s.id)).join(', ')}]`);
      if (verbose) console.log(`      ${r.text}`);
    }
  }
  if (verbose) {
    const weak = scams.filter((r) => r.got.verdict === 'suspicious');
    if (weak.length) {
      console.log('\n  scams only marked suspicious:');
      for (const r of weak) console.log(`    ${r.id}  [${r.got.patterns.map((p) => p.id + ':' + p.weight).concat(r.got.signals.map((s) => s.id)).join(', ')}]`);
    }
  }
  console.log('');
}
