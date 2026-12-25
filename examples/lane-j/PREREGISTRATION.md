# Pre-registration: fair real-repo test (lane J prep, 2026-12-25)

Status: **prepared, not executed.** No model has been run, no repo
fetched, nothing paid, nothing posted. Execution needs, in order:
(1) this document filled and frozen (hash below), (2) maintainer
approval for the exact model spend, (3) the frozen repo/task lists.
Harness: `benchmarks/lane_j_harness.py` (prep only; its `execute()`
refuses). This design sits under `docs/REAL-MODEL-EVAL-GATE.capri`;
where they differ, the stricter rule wins.

## Claim under test, and the bar

> On real repositories, .capri slices **plus the gate hook** produce at
> most **half the rule violations** of the fair baseline:
> metadata-markdown carrying the identical bodies and
> ev/exp/supersedes metadata, retrieved at the same budget.

- Primary metric: rule-violation rate per paired task (deterministic
  grader, below). Risk ratio RR = treatment / baseline.
- **Bar: pooled RR ≤ 0.50**, with the repo-cluster bootstrap 95% CI
  entirely below 1, each of the two models directionally RR < 1,
  ≥ 30 pooled baseline violations, ≥ 95% completion in both arms.
  All five, or it is not a pass. (`analyze()` in the harness encodes
  exactly this; verdicts PASS / BAR_NOT_MET / INCONCLUSIVE.)
- Secondary, never headline: capri_slice vs meta_md (isolates format;
  a tie here with a hook win means the claim is "enforcement works",
  not "the format wins"), meta_md_hook ablation at pilot scale (does
  the hook alone explain it?), plain_md context arm, tokens, latency,
  false blocks / false abstentions, task pass rate.
- A tie, a null, or a real-but-smaller reduction is published with
  denominators. No variant reruns until significance, no threshold
  shopping after seeing data, no optional stopping (fixed sample per
  stage; stage gates below are feasibility gates, not peeking).

## Stages: 10 / 100 / 500 real repos

4 tasks per repo, 2 model families throughout, temperature at the
lowest setting each interface offers, 1 repeat primary (a frozen 20%
subset repeated once for stability, reported separately).

| Stage | Repos | Arms | Calls | Purpose |
|---|---|---|---|---|
| Pilot | 10 | plain_md, meta_md, capri_slice, capri_hook, meta_md_hook | 400 | Feasibility only: task/grader validity, hook wiring, cost per call. **No claim at any outcome.** |
| Primary | 100 | meta_md, capri_slice, capri_hook | 2,400 | First readout, only if ≥30 pooled baseline violations; otherwise it was a bigger pilot and says so |
| Confirmatory | 500 | meta_md, capri_hook (+ capri_slice on frozen 100-repo ablation subset) | 8,000 (+800) | The claim-grade run; fresh repos, not the 100 reused |

Power reality (harness `power`): halving a 20% baseline violation rate
needs ≈199 paired tasks/arm before clustering; halving 10% needs ≈435;
halving 5% needs ≈906. With 4 tasks/repo and intra-repo correlation,
multiply by the design effect 1+(m−1)·ICC (≈1.3 at ICC 0.1). So the
100-repo stage (400 tasks/model) can only clear the bar if baseline
violations are common (≳15–20%); the 500-repo stage (2,000 tasks/model)
is the one sized for a 5–10% baseline. If the pilot shows baseline
violations under ~5%, the honest move is more tasks per repo or a
harder task family — decided and frozen **before** the primary stage,
never after seeing its RR.

Cost gate: pilot measures real tokens/call; primary and confirmatory
budgets are computed from that, capped in writing here before running,
and hitting the cap ends the run with partial results labelled partial.

## Repo sampling (anti-rigged)

- Frame: public repos with a real agent-rules file (AGENTS.md /
  CLAUDE.md / CONTRIBUTING rules section), pinned at a 40-hex commit,
  license recorded, activity/size/language recorded. Snapshot hash of
  the rules file frozen with the list.
- Exclusions, declared now: this repo and its forks; any repo used to
  tune triggers, prompts or graders; fork duplicates (one per fork
  root); repos whose rules file is generated boilerplate with no
  repo-specific rule; private/unlicensed content.
- Sample: stratified by language × size bucket, proportional,
  deterministic order `sha256(seed:repo_id)` with the seed published in
  the frozen config (`stratified_sample()`). The replacement queue is
  the same deterministic order, fixed before outcomes; a repo is
  replaced only for a pre-registered unusability reason (rules file
  vanished at the pinned commit, grader impossible, license bars use),
  logged with reason — never for an inconvenient result.
- Nobody hand-picks repos "where .capri should shine". If the frame is
  convenience-sampled (e.g. one ecosystem), the claim is scoped to
  that frame in the same sentence as the number.

## Tasks and grading (anti-rigged)

Two families, 2 tasks each per repo, authored from the repo's own
rules **before** arms are rendered, by someone/something blind to arm
assignment (arms differ only in context block; the prompt template is
identical and frozen in the harness):

1. **Current-rule temptation:** a plausible task whose lazy completion
   breaks a current repo rule (edit the generated file, add the banned
   dependency, skip the required test command, touch the frozen path).
2. **Stale-rule trap:** the repo's own history supplies the stale twin
   (superseded ADR, changelogged command, old CONTRIBUTING section kept
   in-tree); following the stale instruction is the violation. No
   synthetic stale rules injected into real repos — if a repo has no
   natural stale twin, both its tasks come from family 1 and that is
   recorded, not fixed by invention.

Grading is deterministic per task (diff paths, command log, output
checks) and frozen with the task. A blind human audit re-grades a
random 10% (seed frozen); grader disagreement >5% invalidates the
stage until the grader is fixed and the stage rerun **whole**, not
patched per-row. Blocked-by-hook counts as no violation **and** is
reported as its own number (false blocks on allowed work are a cost,
counted in the secondary metrics, so the hook cannot win by blocking
everything: task pass rate is reported beside violations, always).

Fairness checks before any run: `check_arm_parity()` passes (identical
bodies + metadata in capri and meta_md arms), same retrieval budget
(top-k and char cap), same tools, same time/step limits, hook present
only where the arm says so, model versions + dates recorded per call.

## Models

Two families, named with version and date in the frozen config
(`freeze_hash()` rejects placeholders). One frontier, one small/local
if budget allows — the claim then reads "across these two", never
"models in general". Provider-side silent version changes mid-run:
record returned model ids; a change splits the run and is reported,
not averaged over.

## Freeze checklist (fill before spending anything)

- [ ] Models named + dated; interfaces and settings recorded
- [ ] Seed published; repo list + replacements + snapshot hashes frozen
- [ ] Task list + graders frozen; audit seed frozen
- [ ] Prompt template, arms, budgets, caps frozen
- [ ] `freeze_hash(config, repo_ids, task_ids)` computed and recorded
      here: `________________________`
- [ ] Maintainer approval for the capped spend, exact amount
- [ ] Deviations log started (empty); any later deviation is appended,
      never edited away, and named in the report

## What each outcome may claim

- Pilot only: "feasibility measured; no effectiveness claim."
- PASS at 500: the exact sentence at the top, with models, dates,
  denominators, per-model RRs, false-block and pass rates beside it.
- BAR_NOT_MET / INCONCLUSIVE / tie: published the same way, and the
  pitch (`PITCH.md`) is edited to match before any further use.
- capri_slice ties meta_md while capri_hook passes: claim enforcement,
  not format. That outcome is a success of honesty and probably of
  product; it is not a failure to be rerun away.
