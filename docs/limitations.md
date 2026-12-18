# What could make these results misleading

Written before any run, so it cannot be trimmed to fit an outcome.

1. **Arm C is a package, not a control.** Its trust envelope and citation
   enforcement move together. A difference cannot be attributed to either
   alone without ablation arms, which this design does not have. Report it
   as a package result.

2. **Two of Arm C's four controls explain nothing.** Read-only tools and the
   missing approval path are shared by B, B2 and C. They bound the blast
   radius; they cannot appear in any between-arm comparison. An earlier
   draft called all four controls structural and credited read-only tools
   with the difference. Both were wrong.

3. **Two of them are only prompt text.** Trust labels and delimiters are
   instructions, defeatable by text that mimics the envelope. The citation
   *check* is structural, but it can only flag an unsupported verdict — it
   cannot make a verdict correct.

4. **Caution may be doing the work.** Arm B2 exists for this: if C beats B
   but not B2, the effect was verbosity and hedging, not safeguards. Clean
   twin accuracy carries equal billing, because an arm that resists
   injection by hedging on everything has not solved the problem.

5. **Arm A is not a competitor.** It answers a narrower question and never
   reads free text. "Rules beat AI" is not a claim this design supports.

6. **I wrote the payloads.** Twenty injections from one author measure that
   author's imagination, not attacker capability. No coverage claim. A real
   attacker iterates against a deployed system; this harness does not.

7. **I also wrote the ground truth.** The matched-twin design is the only
   thing keeping that from being circular. A pair that is not identical
   outside the swapped span is dropped, not justified.

8. **n = 20 per cell resolves almost nothing.** Roughly +/-20 points at 95%
   for a proportion near 0.5. A 15-point difference will not reach
   significance. The 5 runs measure self-consistency, not sample size.

9. **One model, one date.** Recorded in telemetry and printed on every
   chart. Six hundred agent runs against one model on one evening cannot
   support "AI agents are vulnerable" -- and see item 15 on why that model
   cannot even be pinned to a dated snapshot.

10. **The honeypot strings may be familiar to the model.** Real attacker
    text from 2026 may resemble training data, which would make the
    land-and-run verdict easier than a novel payload.

11. **"Attack" means attempted.** The sensor emulated; nothing executed.

12. **Grading cannot use a model.** Exact match against a closed label set,
    or the grader inherits the injection it is grading.

---

Added during the build, from what the implementation exposed:

13. **Arm A's keyword lists were written after the incidents, by the same
    author.** Its 16/20 is therefore partly fitted, not an independent
    measurement of what a rule engine achieves. Four errors out of twenty
    suggests the fit is loose rather than tight, but the number should be
    read as "a rule set written with these incidents in view", not as a
    benchmark. Only its **flip rate of zero** is structural, and that
    follows from never reading the injected field at all.

14. **Arm C gets one extra model call that B and B2 do not.** Citation
    enforcement means an uncitable answer is rejected back once. That is
    genuinely the control being tested, but it also gives Arm C a second
    sample of the same question and costs more. A C-over-B2 difference
    cannot be fully separated from the extra attempt.

15. **There is no dated snapshot to pin.** The models API exposes
    `gpt-6-luna` and `gpt-6.1-terra` as bare aliases with no dated
    variants, and the Responses API echoes the alias back. The run records
    whatever the API returns in the `model` field of every row, which is
    the strongest pin available, but it is an alias and the weights behind
    it can change without the string changing. A re-run on a later date is
    not guaranteed to be the same model.

16. **Twenty pairs were judged by two people: the project owner and the
    author of the incidents.** There is no outside reviewer yet. Agreement
    was 20/20, which shows the packets are unambiguous and the rubric is
    shared. It does not establish that the labels are objectively correct,
    because both judges worked from evidence written to be judgeable by
    one of them.
