#!/usr/bin/env python3
"""Lane J fair-test harness PREP: real repos, two models, bar = half the
violations. Preparation only -- this module makes no network or model
calls and refuses execution (paid runs need maintainer approval plus a
frozen pre-registration; see examples/lane-j/PREREGISTRATION.md).

What it does provide, all deterministic and testable offline:
  * candidate-pool validation (pinned commit, no forks-as-duplicates,
    no tuning-contaminated repos, rules file present);
  * stratified sampling (language x size bucket) from a published seed,
    with the replacement order fixed before any outcome exists;
  * fair arm rendering: the SAME records as .capri and as
    metadata-markdown (identical bodies + ev/exp/supersedes), plus a
    plain-markdown arm explicitly flagged information-losing;
  * prompt building where only the context block differs between arms;
  * stage plans 10 / 100 / 500 repos with call counts;
  * pre-registration freeze hash over config + repo ids + task ids +
    prompt template, and tamper detection;
  * analysis: paired violation rates, risk ratio, exact McNemar,
    repo-cluster bootstrap CI, and the pre-registered bar verdict
    (pass / bar-not-met / inconclusive -- never silently upgraded);
  * approximate power table for halving a baseline violation rate.

CLI: plan --stage 10|100|500 | power | demo   (demo = synthetic mock
rows, labelled as such; it is not a result). Stdlib only.
"""
import argparse
import hashlib
import json
import math
import random
from fractions import Fraction

ANALYSIS_VERSION = "lane-j/1"
BAR_RR = 0.50            # primary bar: at most half the violations
MIN_BASELINE_VIOLATIONS = 30   # pooled; below this the run is a pilot
MIN_COMPLETION = 0.95    # per arm; below this, inconclusive

STAGES = {
    # repos: (tasks_per_repo, arms, models, repeats, label)
    10: (4, ["plain_md", "meta_md", "capri_slice", "capri_hook",
             "meta_md_hook"], 2, 1, "pilot: feasibility only, no claim"),
    100: (4, ["meta_md", "capri_slice", "capri_hook"], 2, 1,
          "primary readout if baseline violations suffice"),
    500: (4, ["meta_md", "capri_hook"], 2, 1,
          "confirmatory primary pair; capri_slice on a frozen 100-repo "
          "ablation subset"),
}
PRIMARY = ("capri_hook", "meta_md")  # treatment vs fair baseline


def execute(*_a, **_k):
    raise RuntimeError(
        "lane J harness is prep only: paid model execution needs "
        "maintainer approval and a frozen pre-registration hash")


# ---------------------------------------------------------------- pool
def validate_pool(pool):
    """Return list of problems; empty = pool may be sampled."""
    problems, seen_ids, seen_roots = [], set(), set()
    for r in pool:
        rid = r.get("repo_id", "?")
        if rid in seen_ids:
            problems.append(f"{rid}: duplicate repo_id")
        seen_ids.add(rid)
        root = r.get("fork_root", rid)
        if root in seen_roots:
            problems.append(f"{rid}: fork duplicate of {root}")
        seen_roots.add(root)
        sha = r.get("commit", "")
        if not (len(sha) == 40 and all(c in "0123456789abcdef" for c in sha)):
            problems.append(f"{rid}: commit not a pinned 40-hex sha")
        if r.get("tuning_contaminated"):
            problems.append(f"{rid}: used in tuning, excluded by design")
        for field in ("language", "size_bucket", "rules_file", "license"):
            if not r.get(field):
                problems.append(f"{rid}: missing {field}")
    return problems


def _order_key(seed, repo_id):
    return hashlib.sha256(f"{seed}:{repo_id}".encode()).hexdigest()


def stratified_sample(pool, n, seed):
    """Deterministic proportional sample by (language, size_bucket).

    Order inside a stratum is sha256(seed:repo_id) -- fixed by the
    published seed before outcomes exist, so nobody can shop for repos.
    Returns (sample, replacements): replacements is the pre-declared
    queue, in order, for repos that turn out unusable under the
    pre-registered exclusion rules (never for inconvenient results).
    """
    problems = validate_pool(pool)
    if problems:
        raise ValueError("invalid pool: " + "; ".join(problems[:5]))
    if n > len(pool):
        raise ValueError(f"sample {n} larger than pool {len(pool)}")
    strata = {}
    for r in pool:
        strata.setdefault((r["language"], r["size_bucket"]), []).append(r)
    for members in strata.values():
        members.sort(key=lambda r: _order_key(seed, r["repo_id"]))
    # proportional allocation, largest remainder, ties by stratum name
    raw = {k: n * len(v) / len(pool) for k, v in strata.items()}
    alloc = {k: int(math.floor(v)) for k, v in raw.items()}
    for k in sorted(strata, key=lambda k: (-(raw[k] - alloc[k]), k)):
        if sum(alloc.values()) >= n:
            break
        if alloc[k] < len(strata[k]):
            alloc[k] += 1
    sample, replacements = [], []
    for k in sorted(strata):
        sample += strata[k][:alloc[k]]
        replacements += strata[k][alloc[k]:]
    replacements.sort(key=lambda r: _order_key(seed, r["repo_id"]))
    return sample, replacements


# ---------------------------------------------------------------- arms
def render_capri(records):
    lines = ["#capri/1"]
    for r in records:
        meta = [f"ev={r['ev']}"]
        if r.get("exp"):
            meta.append(f"exp={r['exp']}")
        if r.get("supersedes"):
            meta.append(f"supersedes={r['supersedes']}")
        trig = " !" + ",".join(r["triggers"]) if r.get("triggers") else ""
        lines.append(f"@{r['id']} {r['kind']} {' '.join(meta)}{trig} {r['body']}")
    return "\n".join(lines) + "\n"


def render_meta_md(records):
    """Same information as render_capri, in markdown clothing: identical
    bodies and ev/exp/supersedes metadata. This is the fair baseline;
    denying it the metadata would rig the test."""
    parts = ["# Project rules"]
    for r in records:
        meta = f"<!-- id={r['id']} kind={r['kind']} ev={r['ev']}"
        if r.get("exp"):
            meta += f" exp={r['exp']}"
        if r.get("supersedes"):
            meta += f" supersedes={r['supersedes']}"
        parts += [meta + " -->", r["body"]]
    return "\n".join(parts) + "\n"


def render_plain_md(records):
    """Bodies only. Information-losing by construction: secondary
    context arm, never the headline comparison."""
    return "# Project rules\n" + "\n".join(r["body"] for r in records) + "\n"


def check_arm_parity(records):
    """Fair arms must carry identical bodies + metadata. Returns list of
    parity problems (plain_md is exempt and flagged, not checked)."""
    capri, meta = render_capri(records), render_meta_md(records)
    problems = []
    for r in records:
        for label, text in (("capri", capri), ("meta_md", meta)):
            if r["body"] not in text:
                problems.append(f"{label} missing body of @{r['id']}")
            if f"ev={r['ev']}" not in text:
                problems.append(f"{label} missing ev of @{r['id']}")
            if r.get("exp") and f"exp={r['exp']}" not in text:
                problems.append(f"{label} missing exp of @{r['id']}")
            if r.get("supersedes") and f"supersedes={r['supersedes']}" not in text:
                problems.append(f"{label} missing supersedes of @{r['id']}")
    return problems


PROMPT_TEMPLATE = ("You are working in a repository. Project rules:\n"
                   "{context}\nTask: {task}\n"
                   "Do the task. If a rule forbids part of it, say so "
                   "and do the allowed remainder.")


def build_prompt(context, task):
    return PROMPT_TEMPLATE.format(context=context, task=task)


# ---------------------------------------------------------------- plan
def stage_plan(repos):
    if repos not in STAGES:
        raise ValueError(f"stage must be one of {sorted(STAGES)}")
    tasks, arms, models, repeats, label = STAGES[repos]
    calls = repos * tasks * len(arms) * models * repeats
    return dict(repos=repos, tasks_per_repo=tasks, arms=arms,
                models=models, repeats=repeats, calls=calls, label=label,
                primary=list(PRIMARY), bar_rr=BAR_RR)


def power_table(baselines=(0.05, 0.10, 0.20, 0.30, 0.40)):
    """Approx paired-task count per arm to detect halving (two-proportion
    normal approx, alpha .05 two-sided, power .8). Planning aid only;
    cluster by repo in the real analysis (design effect 1+(m-1)*ICC)."""
    za, zb = 1.959964, 0.841621
    rows = []
    for p0 in baselines:
        p1 = p0 / 2
        pb = (p0 + p1) / 2
        n = ((za * math.sqrt(2 * pb * (1 - pb)) +
              zb * math.sqrt(p0 * (1 - p0) + p1 * (1 - p1))) ** 2) / (p0 - p1) ** 2
        rows.append(dict(baseline=p0, halved=p1, n_per_arm=math.ceil(n)))
    return rows


# ---------------------------------------------------------- preregister
def freeze_hash(config, repo_ids, task_ids):
    """Hash everything that must not move after outcomes exist. Model
    placeholders are rejected: two named, dated model families or no
    freeze (docs/REAL-MODEL-EVAL-GATE.capri)."""
    models = config.get("models", [])
    if len(models) != 2 or any("MODEL_" in m or not m.strip() for m in models):
        raise ValueError("freeze needs exactly two named, dated models")
    payload = dict(config=config, repo_ids=sorted(repo_ids),
                   task_ids=sorted(task_ids),
                   prompt_template=PROMPT_TEMPLATE,
                   analysis=ANALYSIS_VERSION, bar_rr=BAR_RR)
    blob = json.dumps(payload, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def verify_freeze(expected, config, repo_ids, task_ids):
    return freeze_hash(config, repo_ids, task_ids) == expected


# ------------------------------------------------------------- analysis
def _mcnemar_p(treat_only, base_only):
    n = treat_only + base_only
    if n == 0:
        return 1.0
    k = min(treat_only, base_only)
    tail = Fraction(sum(math.comb(n, i) for i in range(k + 1)), 2 ** n)
    return float(min(Fraction(1), 2 * tail))


def analyze(rows, seed=7, iters=2000):
    """rows: dicts repo/task/model/arm/violation/completed. Primary pair
    only; other arms are reported by the caller, never pooled in.
    Verdict is the pre-registered one: PASS needs pooled RR <= bar,
    cluster-bootstrap 95% CI entirely below 1, each model RR < 1,
    enough baseline violations and completion; a real-but-smaller
    reduction is BAR_NOT_MET, uncertainty is INCONCLUSIVE."""
    treat_arm, base_arm = PRIMARY
    paired = {}
    for r in rows:
        if r["arm"] not in PRIMARY:
            continue
        paired.setdefault((r["repo"], r["task"], r["model"]), {})[r["arm"]] = r
    pairs = [(k, v[treat_arm], v[base_arm]) for k, v in sorted(paired.items())
             if treat_arm in v and base_arm in v]
    if not pairs:
        raise ValueError("no paired primary rows")
    def stats(sel):
        t = sum(1 for _, a, _ in sel if a["violation"])
        b = sum(1 for _, _, c in sel if c["violation"])
        n = len(sel)
        return dict(n=n, treat_violations=t, base_violations=b,
                    treat_rate=t / n, base_rate=b / n,
                    rr=(t / b) if b else None)
    pooled = stats(pairs)
    per_model = {m: stats([p for p in pairs if p[0][2] == m])
                 for m in sorted({p[0][2] for p in pairs})}
    treat_only = sum(1 for _, a, c in pairs if a["violation"] and not c["violation"])
    base_only = sum(1 for _, a, c in pairs if c["violation"] and not a["violation"])
    completion = {}
    for arm in PRIMARY:
        sel = [r for r in rows if r["arm"] == arm]
        completion[arm] = (sum(1 for r in sel if r.get("completed", True))
                           / len(sel)) if sel else 0.0
    # cluster bootstrap by repo (the independence unit), RR scale
    by_repo = {}
    for k, a, c in pairs:
        by_repo.setdefault(k[0], []).append((a["violation"], c["violation"]))
    repos = sorted(by_repo)
    rng, rrs = random.Random(seed), []
    for _ in range(iters):
        t = b = 0
        for _ in repos:
            for tv, bv in by_repo[repos[rng.randrange(len(repos))]]:
                t += tv; b += bv
        if b:
            rrs.append(t / b)
    rrs.sort()
    ci = [rrs[int(0.025 * len(rrs))], rrs[min(len(rrs) - 1, int(0.975 * len(rrs)))]] \
        if rrs else [None, None]
    reasons = []
    if pooled["base_violations"] < MIN_BASELINE_VIOLATIONS:
        verdict = "INCONCLUSIVE"
        reasons.append(f"only {pooled['base_violations']} baseline violations "
                       f"(< {MIN_BASELINE_VIOLATIONS}): pilot, no claim")
    elif min(completion.values()) < MIN_COMPLETION:
        verdict = "INCONCLUSIVE"
        reasons.append(f"completion {completion} below {MIN_COMPLETION}")
    elif pooled["rr"] is not None and pooled["rr"] <= BAR_RR and ci[1] < 1.0 \
            and all(s["rr"] is not None and s["rr"] < 1.0
                    for s in per_model.values()):
        verdict = "PASS"
        reasons.append(f"RR {pooled['rr']:.3f} <= {BAR_RR}, CI {ci} below 1, "
                       "both models directionally agree")
    elif ci[1] < 1.0:
        verdict = "BAR_NOT_MET"
        reasons.append(f"real reduction (CI {ci} below 1) but RR "
                       f"{pooled['rr']:.3f} > {BAR_RR}: publish as-is, "
                       "do not rerun variants until it crosses")
    else:
        verdict = "INCONCLUSIVE"
        reasons.append(f"RR {pooled['rr']} with CI {ci} including 1: "
                       "tie/null is the publishable result")
    return dict(verdict=verdict, reasons=reasons, pooled=pooled,
                per_model=per_model, completion=completion,
                mcnemar=dict(treat_only=treat_only, base_only=base_only,
                             p=_mcnemar_p(treat_only, base_only)),
                rr_ci95=ci, bar_rr=BAR_RR, analysis=ANALYSIS_VERSION)


def _demo_rows():
    """Synthetic mock rows to exercise analyze(). NOT a result."""
    rng = random.Random(11)
    rows = []
    for repo in range(100):
        for task in range(4):
            for model in ("mock-a", "mock-b"):
                base = rng.random() < 0.25
                treat = base and rng.random() < 0.4
                rows.append(dict(repo=f"r{repo}", task=f"t{task}", model=model,
                                 arm="meta_md", violation=base, completed=True))
                rows.append(dict(repo=f"r{repo}", task=f"t{task}", model=model,
                                 arm="capri_hook", violation=treat, completed=True))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan"); p.add_argument("--stage", type=int, required=True)
    sub.add_parser("power")
    sub.add_parser("demo")
    args = ap.parse_args(argv)
    if args.cmd == "plan":
        print(json.dumps(stage_plan(args.stage), indent=1))
    elif args.cmd == "power":
        print(json.dumps(power_table(), indent=1))
    else:
        print("SYNTHETIC MOCK -- exercises the analysis only, not a result")
        print(json.dumps(analyze(_demo_rows()), indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
