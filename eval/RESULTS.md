# Eval results

All messages are synthetic: written for this project to match scam scripts described in official advisories and news reports, not collected from real victims. Treat the numbers as a sanity check, not a measure of real-world accuracy.

"Flagged" means the verdict was `scam_likely` or `suspicious`. A false alarm is a legit message that was flagged.

## Round 1 (engine 0.1.0)

| Set | Used for tuning? | Scams flagged | Legit falsely flagged |
|---|---|---|---|
| `cases.json` (73 then; 76 now) | yes | 48/48 | 0/25 |
| `holdout.json` (36) | no, first run | 19/24 (79%) | 1/12 |

Held-out misses on the first run: a Hinglish "ED ki team" threat, "read out the code to me", "approve it and enter your PIN so the money comes to you", a per-task YouTube job that never said "job", a sextortion message that said "transfer 30k", and a police awareness message ("there is no such thing as a digital arrest") flagged as a scam.

## Round 2 (engine 0.1.1, after fixing round 1 misses)

`holdout.json` was used for those fixes, so a second set, `holdout2.json`, was written afterwards with harder messages: typos and SMS-speak, scams that quote safety advice ("Bank never asks for OTP. Your account is suspended…"), forwarded awareness posts, and real messages that sound scary (blocked NetBanking, a grandparent in hospital, a friend asking for cab money).

| Set | Used for tuning? | Scams flagged | Legit falsely flagged |
|---|---|---|---|
| `holdout2.json` (40) | no, first run | **24/28 (86%)** | **2/12 (17%)** |

First-run misses: a police "secret matter" script written in SMS-speak, a Hinglish call from a "son" at a police station, a "100% accuracy, no loss" trading group, and a fake monthly-allowance scheme. False alarms: a Hindi awareness post about digital arrest, and a Hinglish job message saying "koi registration fee nahi hai".

These were then fixed (Hindi/Hinglish advice phrasing, "no fee" phrasing, missing words), so after round 2 all three sets pass. **The untuned numbers above are the honest estimate; the 100% after fixing is not.** The next step is a set of real, consented messages, or one written by someone who has not seen the rules.

## Reproduce

```bash
node eval/run.js                       # tuning set
node eval/run.js eval/holdout.json
node eval/run.js eval/holdout2.json --verbose
```
