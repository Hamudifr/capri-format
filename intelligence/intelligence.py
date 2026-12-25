"""Lane2 intelligence prototype: measurable, local, stdlib-only primitives.

No downloads, no network, deterministic. Every component returns plain
dicts/lists with explicit denominators so results can be benchmarked
against a baseline instead of asserted.

Components
----------
1.  HashingEmbedder / TfidfIndex   - local semantic retrieval (L4: token +
    char-ngram hashing, light stemming, synonym canonicalisation, IDF)
2.  sufficiency                    - is the evidence enough for the facets?
3.  RegretTracker                  - realised regret vs oracle, per policy
4.  counterfactual_replay          - re-run a trace under an intervention
5.  merge_simulations              - pool simulation outcome distributions
6.  health                         - diagnostics / health score
7.  StagePredictor                 - predictive task-stage (Markov + duration)
8.  compress_hierarchy             - query-aware hierarchy compression
9.  decompose / inherit / uncertainty / causal_effect / check_boundary /
    rank_open_questions            - goal structure & epistemic scaffolding
10. calibration                    - Brier / ECE / log-loss / recalibration
11. dependency_impact              - blast radius + critical path
12. Observability                  - spans, counters, latency percentiles
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from collections import Counter, defaultdict, deque

# ---------------------------------------------------------------- utilities

def _clip(x, lo=0.0, hi=1.0):
    if not isinstance(x, (int, float)) or isinstance(x, bool) or x != x:
        return lo  # NaN fails closed, never open
    return max(lo, min(hi, x))

def _finite(x, name="value"):
    if not isinstance(x, (int, float)) or isinstance(x, bool) \
            or x != x or x in (float("inf"), float("-inf")):
        raise ValueError(f"{name} must be a finite number")
    return float(x)

def _mean(xs):
    return sum(xs) / len(xs) if xs else 0.0

def _quantile(sorted_xs, q):
    if not sorted_xs:
        return 0.0
    if len(sorted_xs) == 1:
        return float(sorted_xs[0])
    pos = q * (len(sorted_xs) - 1)
    lo, hi = int(math.floor(pos)), int(math.ceil(pos))
    if lo == hi:
        return float(sorted_xs[lo])
    return sorted_xs[lo] + (sorted_xs[hi] - sorted_xs[lo]) * (pos - lo)

# ------------------------------------------------- 1. local semantic embed

_SYNONYMS = {
    "purchase": "buy", "bought": "buy", "buying": "buy",
    "cost": "price", "pricing": "price",
    "quick": "fast", "rapid": "fast", "speedy": "fast",
    "error": "bug", "failure": "bug", "crash": "bug", "broken": "bug",
    "fix": "repair", "fixed": "repair",
    "big": "large", "huge": "large",
    "start": "begin", "launch": "begin", "finish": "end", "complete": "end",
    "show": "display", "render": "display",
    "save": "store", "delete": "remove",
    "user": "account", "login": "account", "sign": "account",
    "test": "verify", "check": "verify", "validate": "verify",
    "memory": "recall", "remember": "recall",
    "agent": "capri", "assistant": "capri",
    "image": "picture", "photo": "picture", "draw": "picture",
    "song": "music", "audio": "music", "voice": "music",
}
_SUFFIXES = ("ingly", "edly", "ing", "edly", "ed", "ly", "es", "s")

def _stem(w: str) -> str:
    w = _SYNONYMS.get(w, w)
    for suf in _SUFFIXES:
        if len(w) > len(suf) + 3 and w.endswith(suf):
            w = w[: -len(suf)]
            break
    return _SYNONYMS.get(w, w)

def tokenize(text: str) -> list[str]:
    return [_stem(t) for t in re.findall(r"[a-z0-9]+", text.lower())]

def _features(text: str):
    """(feature, weight): stemmed tokens (1.0) + char 3/4-grams (0.35)."""
    toks = tokenize(text)
    for t in toks:
        yield t, 1.0
        padded = f"#{t}#"
        for n in (3, 4):
            for i in range(len(padded) - n + 1):
                yield f"g{n}:{padded[i:i+n]}", 0.35

class HashingEmbedder:
    """Signed feature hashing into a fixed dim. Deterministic, no downloads."""

    def __init__(self, dim: int = 512):
        if dim < 16:
            raise ValueError("dim must be >= 16")
        self.dim = dim
        self.idf: dict[str, float] = {}
        self.n_docs = 0

    def fit(self, corpus: list[str]) -> "HashingEmbedder":
        df: Counter = Counter()
        for doc in corpus:
            for feat in {f for f, _ in _features(doc)}:
                df[feat] += 1
        self.n_docs = len(corpus)
        self.idf = {f: math.log((1 + self.n_docs) / (1 + c)) + 1.0
                    for f, c in df.items()}
        return self

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tf: Counter = Counter()
        weights: dict[str, float] = {}
        for feat, w in _features(text):
            tf[feat] += 1
            weights[feat] = w
        for feat, c in tf.items():
            h = int(hashlib.md5(feat.encode()).hexdigest()[:8], 16)
            idx, sign = h % self.dim, (1.0 if (h >> 31) & 1 else -1.0)
            idf = self.idf.get(feat, math.log(1 + self.n_docs) + 1.0)
            vec[idx] += sign * weights[feat] * (1.0 + math.log(c)) * idf
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    @staticmethod
    def cosine(a: list[float], b: list[float]) -> float:
        return sum(x * y for x, y in zip(a, b))

class TfidfIndex:
    """Semantic index over documents; search returns scored hits."""

    def __init__(self, dim: int = 512):
        self.embedder = HashingEmbedder(dim)
        self.docs: list[tuple[str, str]] = []
        self.vecs: list[list[float]] = []

    def add(self, doc_id: str, text: str) -> None:
        self.docs = [(d, t) for d, t in self.docs if d != doc_id]
        self.docs.append((doc_id, text))
        self.vecs = []  # stale index: force rebuild on next search

    def build(self) -> "TfidfIndex":
        self.embedder.fit([t for _, t in self.docs])
        self.vecs = [self.embedder.embed(t) for _, t in self.docs]
        return self

    def search(self, query: str, k: int = 5) -> list[dict]:
        if k is None or k <= 0:
            return []
        if len(self.vecs) != len(self.docs):
            self.build()
        q = self.embedder.embed(query)
        scored = sorted(
            ({"id": d, "score": round(self.embedder.cosine(q, v), 6)}
             for (d, _), v in zip(self.docs, self.vecs)),
            key=lambda r: -r["score"])
        return scored[:k]

def keyword_baseline_search(docs, query, k=5):
    """Exact-token-overlap baseline (no stemming/synonyms/ngrams).
    Score is distinct query-term coverage in 0..1."""
    if k is None or k <= 0:
        return []
    q = set(re.findall(r"[a-z0-9]+", query.lower()))
    if not q:
        return []
    scored = []
    for doc_id, text in docs:
        toks = set(re.findall(r"[a-z0-9]+", text.lower()))
        score = len(toks & q) / len(q)
        scored.append({"id": doc_id, "score": round(score, 6)})
    return sorted(scored, key=lambda r: -r["score"])[:k]

# ------------------------------------------------------- 2. sufficiency

def sufficiency(evidence: list[dict], required_facets: list[str],
                threshold: float = 0.7) -> dict:
    """evidence items: {facets:[..], quality:0..1, age_days:float}.
    Score = facet coverage weighted by best quality*recency per facet,
    discounted when all evidence is one source (no diversity)."""
    if not required_facets:
        return {"score": 1.0, "sufficient": True, "missing": [],
                "covered": [], "denominator": 0}
    best: dict[str, float] = {}
    sources = set()
    for ev in evidence:
        sources.add(ev.get("source", "default"))
        age = ev.get("age_days", 0.0)
        age = age if isinstance(age, (int, float)) and age == age else 1e9
        recency = math.exp(-max(0.0, age) / 90.0)
        strength = _clip(ev.get("quality", 0.5)) * recency
        for f in ev.get("facets", []):
            best[f] = max(best.get(f, 0.0), strength)
    covered = [f for f in required_facets if best.get(f, 0.0) >= 0.5]
    missing = [f for f in required_facets if f not in covered]
    raw = _mean([best.get(f, 0.0) for f in required_facets])
    diversity = 1.0 if len(sources) >= 2 or len(evidence) <= 1 else 0.85
    score = _clip(raw * diversity)
    return {"score": round(score, 6), "sufficient": score >= threshold and not missing,
            "missing": missing, "covered": covered,
            "denominator": len(required_facets),
            "n_evidence": len(evidence), "n_sources": len(sources)}

# ------------------------------------------------------------- 3. regret

class RegretTracker:
    """Log (policy, chosen utility, oracle utility); regret = oracle-chosen."""

    def __init__(self):
        self.rows: list[dict] = []

    def record(self, policy: str, chosen: float, oracle: float,
               predicted: float | None = None) -> float:
        chosen, oracle = _finite(chosen, "chosen"), _finite(oracle, "oracle")
        if predicted is not None:
            predicted = _finite(predicted, "predicted")
        regret = max(0.0, oracle - chosen)
        self.rows.append({"policy": policy, "chosen": chosen, "oracle": oracle,
                          "predicted": predicted, "regret": regret})
        return regret

    def summary(self) -> dict:
        by: dict[str, list[dict]] = defaultdict(list)
        for r in self.rows:
            by[r["policy"]].append(r)
        out = {}
        for policy, rows in by.items():
            n = len(rows)
            out[policy] = {
                "n": n,
                "mean_regret": round(_mean([r["regret"] for r in rows]), 6),
                "cumulative_regret": round(sum(r["regret"] for r in rows), 6),
                "oracle_hit_rate": round(sum(r["regret"] == 0 for r in rows) / n, 6),
                "mean_chosen": round(_mean([r["chosen"] for r in rows]), 6),
                "mean_oracle": round(_mean([r["oracle"] for r in rows]), 6),
            }
        return {"policies": out, "denominator": len(self.rows)}

# ----------------------------------------------- 4. counterfactual replay

def counterfactual_replay(trace: list[dict], reward_model: dict,
                          intervention: dict) -> dict:
    """trace: [{state, action, reward}]. reward_model[(state,action)]->reward
    (fallback: mean observed reward for that action, else 0).
    intervention: {index: new_action} or {'policy': {state: action}}.
    Replays deterministically; states are held fixed (no dynamics model) --
    that limitation is reported, not hidden."""
    by_action: dict[str, list[float]] = defaultdict(list)
    for step in trace:
        by_action[step["action"]].append(step["reward"])
    fallback = {a: _mean(v) for a, v in by_action.items()}
    factual = sum(s["reward"] for s in trace)
    cf_total, changed = 0.0, 0
    for i, step in enumerate(trace):
        new = intervention.get(i)
        if new is None and "policy" in intervention:
            new = intervention["policy"].get(step["state"], step["action"])
        action = new if new is not None else step["action"]
        if action != step["action"]:
            changed += 1
            cf_total += reward_model.get((step["state"], action),
                                         fallback.get(action, 0.0))
        else:
            cf_total += step["reward"]
    return {"factual_total": round(factual, 6),
            "counterfactual_total": round(cf_total, 6),
            "delta": round(cf_total - factual, 6),
            "steps_changed": changed, "denominator": len(trace),
            "limitation": "states held fixed; no transition dynamics"}

# --------------------------------------------------- 5. simulation merge

def merge_simulations(runs: list[dict]) -> dict:
    """runs: [{samples:[float], weight:float=1}]. Pools samples with
    per-run weights (replication-free: weighted mean/var/quantiles via
    sorted weighted CDF), reports between-run disagreement."""
    pts: list[tuple[float, float]] = []
    run_means = []
    for run in runs:
        samples = [_finite(x, "sample") for x in run.get("samples", [])]
        w = _finite(run.get("weight", 1.0), "weight")
        if w < 0:
            raise ValueError("weight must be >= 0")
        if not samples or w == 0:
            continue
        run_means.append(_mean(samples))
        pts.extend((float(s), w / len(samples)) for s in samples)
    if not pts:
        return {"n_runs": 0, "denominator": 0, "mean": 0.0}
    total_w = sum(w for _, w in pts)
    if total_w <= 0:
        return {"n_runs": 0, "denominator": 0, "mean": 0.0}
    mean = sum(x * w for x, w in pts) / total_w
    var = sum(w * (x - mean) ** 2 for x, w in pts) / total_w
    pts.sort()
    def wq(q):
        acc = 0.0
        for x, w in pts:
            acc += w
            if acc / total_w >= q:
                return x
        return pts[-1][0]
    return {"n_runs": len(run_means),
            "denominator": sum(len(r.get("samples", [])) for r in runs),
            "mean": round(mean, 6), "std": round(math.sqrt(var), 6),
            "p10": round(wq(0.10), 6), "p50": round(wq(0.50), 6),
            "p90": round(wq(0.90), 6),
            "between_run_std": round(math.sqrt(
                _mean([(m - _mean(run_means)) ** 2 for m in run_means])), 6),
            "run_means": [round(m, 6) for m in run_means]}

# ------------------------------------------------- 6. diagnostics / health

def health(checks: list[dict]) -> dict:
    """checks: [{name, value, warn, fail, direction:'lower_better'|'higher_better',
    weight}]. Score 100 minus weighted penalties; status ok/degraded/down."""
    if not checks:
        return {"score": 100.0, "status": "ok", "failing": [], "denominator": 0}
    total_w = sum(c.get("weight", 1.0) for c in checks) or 1.0
    penalty, failing = 0.0, []
    for c in checks:
        v, warn, fail = c["value"], c["warn"], c["fail"]
        if not all(isinstance(x, (int, float)) and x == x for x in (v, warn, fail)):
            failing.append({"name": c["name"], "value": v, "severity": "fail"})
            penalty += 1.0 * c.get("weight", 1.0) / total_w
            continue
        lower = c.get("direction", "lower_better") == "lower_better"
        badness = 0.0
        if lower:
            if v >= fail: badness = 1.0
            elif v >= warn: badness = 0.5 + 0.5 * (v - warn) / max(1e-9, fail - warn)
        else:
            if v <= fail: badness = 1.0
            elif v <= warn: badness = 0.5 + 0.5 * (warn - v) / max(1e-9, warn - fail)
        if badness:
            failing.append({"name": c["name"], "value": v,
                            "severity": "fail" if badness >= 1.0 else "warn"})
        penalty += badness * c.get("weight", 1.0) / total_w
    score = round(100.0 * (1.0 - penalty), 2)
    status = "down" if any(f["severity"] == "fail" for f in failing) else \
             "degraded" if failing else "ok"
    return {"score": score, "status": status, "failing": failing,
            "denominator": len(checks)}

# ------------------------------------------- 7. predictive / task-stage

class StagePredictor:
    """Markov next-stage prediction + median stage duration, from histories
    like [[('plan',2.0),('build',5.0),('verify',1.0)], ...] (stage, hours)."""

    def __init__(self):
        self.trans: dict[str, Counter] = defaultdict(Counter)
        self.durations: dict[str, list[float]] = defaultdict(list)
        self.starts: Counter = Counter()
        self.n_histories = 0

    def fit(self, histories: list[list[tuple[str, float]]]) -> "StagePredictor":
        for hist in histories:
            if not hist:
                continue
            self.n_histories += 1
            self.starts[hist[0][0]] += 1
            for (stage, dur), nxt in zip(hist, hist[1:] + [("<end>", 0.0)]):
                self.trans[stage][nxt[0]] += 1
                self.durations[stage].append(float(dur))
        return self

    def predict_next(self, stage: str) -> dict:
        counts = self.trans.get(stage, Counter())
        total = sum(counts.values())
        if not total:
            return {"stage": stage, "next": None, "prob": 0.0, "denominator": 0}
        nxt, c = counts.most_common(1)[0]
        return {"stage": stage, "next": nxt, "prob": round(c / total, 6),
                "distribution": {k: round(v / total, 6) for k, v in counts.items()},
                "denominator": total}

    def predict_remaining(self, stage: str, max_steps: int = 20) -> dict:
        """Expected remaining hours following modal transitions."""
        total, cur, path = 0.0, stage, [stage]
        for _ in range(max_steps):
            durs = sorted(self.durations.get(cur, []))
            total += _quantile(durs, 0.5)
            nxt = self.predict_next(cur)["next"]
            if nxt in (None, "<end>"):
                break
            cur = nxt
            path.append(cur)
        return {"expected_hours": round(total, 4), "path": path,
                "completion_prob_next": self.predict_next(stage)["distribution"]
                .get("<end>", 0.0) if self.trans.get(stage) else 0.0}

# -------------------------------------- 8. hierarchy / query compression

def compress_hierarchy(tree: dict, query: str, token_budget: int) -> dict:
    """tree: {id, text, children:[...]}. Greedy select nodes by query
    relevance per token, always keeping ancestors of selected nodes.
    Returns selected ids, tokens used, compression ratio."""
    emb = HashingEmbedder(256)
    flat: list[tuple[dict, list[str]]] = []
    def walk(node, ancestors):
        flat.append((node, ancestors))
        for ch in node.get("children", []):
            walk(ch, ancestors + [node["id"]])
    walk(tree, [])
    emb.fit([n["text"] for n, _ in flat] + [query])
    q = emb.embed(query)
    total_tokens = sum(max(1, len(n["text"].split())) for n, _ in flat)
    scored = []
    for node, ancestors in flat:
        toks = max(1, len(node["text"].split()))
        rel = max(0.0, emb.cosine(q, emb.embed(node["text"])))
        scored.append((rel / math.sqrt(toks), rel, node, ancestors, toks))
    scored.sort(key=lambda r: -r[0])
    by_id = {n["id"]: (n, a) for n, a in flat}
    selected: dict[str, int] = {}
    used = 0
    for _density, rel, node, ancestors, toks in scored:
        if rel <= 0:
            continue
        chain = ancestors + [node["id"]]
        cost = sum(max(1, len(by_id[i][0]["text"].split()))
                   for i in chain if i not in selected)
        if used + cost <= token_budget:
            for i in chain:
                if i not in selected:
                    selected[i] = max(1, len(by_id[i][0]["text"].split()))
            used += cost
    return {"selected_ids": sorted(selected), "tokens_used": used,
            "token_budget": token_budget, "total_tokens": total_tokens,
            "compression_ratio": round(used / total_tokens, 6) if total_tokens else 0.0,
            "denominator": len(flat)}

def head_truncation_baseline(tree: dict, token_budget: int) -> dict:
    """Baseline: take nodes in document order until budget runs out."""
    ids, used = [], 0
    def walk(node):
        nonlocal used
        toks = max(1, len(node["text"].split()))
        if used + toks <= token_budget:
            ids.append(node["id"]); used += toks
        for ch in node.get("children", []):
            walk(ch)
    walk(tree)
    return {"selected_ids": ids, "tokens_used": used}

# -- 9. decomposition/inheritance/uncertainty/causal/boundaries/open-q --

def decompose(goal: str, subtasks: list[dict]) -> dict:
    """subtasks: [{name, effort, uncertainty:0..1, depends_on:[names]}].
    Returns plan with total effort, critical path, propagated uncertainty."""
    names = [s["name"] for s in subtasks]
    if len(names) != len(set(names)):
        raise ValueError("duplicate subtask name")
    for s in subtasks:
        if _finite(s.get("effort", 1.0), "effort") < 0:
            raise ValueError("effort must be >= 0")
        if not 0.0 <= _finite(s.get("uncertainty", 0.0), "uncertainty") <= 1.0:
            raise ValueError("uncertainty must be in 0..1")
    by_name = {s["name"]: s for s in subtasks}
    memo: dict[str, float] = {}
    def crit(name, seen):
        if name in seen or name not in by_name:
            return 0.0  # cycle/missing: never memoised (seen-dependent)
        if name in memo:
            return memo[name]
        s = by_name[name]
        memo[name] = s.get("effort", 1.0) + max(
            (crit(d, seen | {name}) for d in s.get("depends_on", [])), default=0.0)
        return memo[name]
    # uncertainty: independent errors add in quadrature, scaled by effort share
    total_effort = sum(s.get("effort", 1.0) for s in subtasks) or 1.0
    var = sum((s.get("effort", 1.0) / total_effort) ** 2 *
              s.get("uncertainty", 0.0) ** 2 for s in subtasks)
    return {"goal": goal, "n_subtasks": len(subtasks),
            "total_effort": total_effort,
            "critical_path_effort": round(max((crit(s["name"], set())
                                               for s in subtasks), default=0.0), 6),
            "propagated_uncertainty": round(math.sqrt(var), 6),
            "denominator": len(subtasks)}

def inherit_constraints(parent: dict, child: dict) -> dict:
    """Child inherits parent constraints; child may tighten, never loosen
    numeric caps (min) or drop forbidden items (union)."""
    merged = dict(parent)
    conflicts = []
    for key, val in child.items():
        if key not in merged:
            merged[key] = val
        elif isinstance(val, bool) or isinstance(merged[key], bool):
            if val != merged[key]:
                conflicts.append({"key": key, "parent": merged[key],
                                  "child_tried": val, "kept": merged[key]})
        elif isinstance(val, (int, float)) and isinstance(merged[key], (int, float)):
            # caps (max_*) tighten downward; floors (min_*) tighten upward
            if key.startswith("min_"):
                if val < merged[key]:
                    conflicts.append({"key": key, "parent": merged[key],
                                      "child_tried": val, "kept": merged[key]})
                merged[key] = max(merged[key], val)
            else:
                if val > merged[key]:
                    conflicts.append({"key": key, "parent": merged[key],
                                      "child_tried": val, "kept": merged[key]})
                merged[key] = min(merged[key], val)
        elif isinstance(val, (list, set)) and isinstance(merged[key], (list, set)):
            if key.startswith(("allowed", "allowlist")):
                # an allowlist only ever shrinks (intersection), never grows
                kept = sorted(set(merged[key]) & set(val))
                if set(val) - set(merged[key]):
                    conflicts.append({"key": key, "parent": sorted(set(merged[key])),
                                      "child_tried": sorted(set(val)), "kept": kept})
                merged[key] = kept
            else:
                merged[key] = sorted(set(merged[key]) | set(val))
        elif val != merged[key]:
            conflicts.append({"key": key, "parent": merged[key],
                              "child_tried": val, "kept": merged[key]})
    return {"constraints": merged, "conflicts": conflicts,
            "denominator": len(set(parent) | set(child))}

def uncertainty_interval(estimates: list[float], z: float = 1.96) -> dict:
    n = len(estimates)
    if n == 0:
        return {"mean": 0.0, "lo": 0.0, "hi": 0.0, "denominator": 0}
    estimates = [_finite(x, "estimate") for x in estimates]
    m = _mean(estimates)
    sd = math.sqrt(sum((x - m) ** 2 for x in estimates) / (n - 1)) if n > 1 else 0.0  # sample sd
    # n=1: no spread information; report a wide interval, not a point
    half = z * sd / math.sqrt(n) if n > 1 else max(1.0, abs(m))
    return {"mean": round(m, 6), "sd": round(sd, 6),
            "lo": round(m - half, 6), "hi": round(m + half, 6),
            "denominator": n}

def causal_effect(edges: list[tuple[str, str, float]], source: str,
                  target: str) -> dict:
    """Linear DAG: total effect = sum over paths of product of coefficients."""
    adj: dict[str, list[tuple[str, float]]] = defaultdict(list)
    for a, b, coef in edges:
        adj[a].append((b, coef))
    total, paths = 0.0, []
    stack = [(source, 1.0, [source])]
    while stack:
        node, prod, path = stack.pop()
        if node == target and len(path) > 1:
            total += prod
            paths.append({"path": path, "effect": round(prod, 6)})
            continue
        for nxt, coef in adj.get(node, []):
            if nxt not in path:  # cycle guard
                stack.append((nxt, prod * coef, path + [nxt]))
    return {"source": source, "target": target,
            "total_effect": round(total, 6), "paths": paths,
            "denominator": len(edges)}

def check_boundary(action: dict, boundaries: dict) -> dict:
    """boundaries: {allowed_scopes:[], forbidden:[], max_cost:float}.
    action: {scope, tags:[], cost}. Fail-closed on unknown scope."""
    reasons = []
    if action.get("scope") not in boundaries.get("allowed_scopes", []):
        reasons.append(f"scope {action.get('scope')!r} not allowed")
    hit = set(action.get("tags", [])) & set(boundaries.get("forbidden", []))
    if hit:
        reasons.append(f"forbidden tags: {sorted(hit)}")
    cost = action.get("cost", 0)
    if not isinstance(cost, (int, float)) or isinstance(cost, bool) or cost != cost:
        reasons.append("cost is not a finite number")
    elif cost > boundaries.get("max_cost", math.inf):
        reasons.append("cost exceeds max_cost")
    return {"allowed": not reasons, "reasons": reasons}

def rank_open_questions(questions: list[dict]) -> list[dict]:
    """questions: [{q, blocking:0..1, uncertainty:0..1, cost:>0}].
    Priority = blocking * uncertainty / cost (value of information)."""
    ranked = []
    for item in questions:
        score = (item.get("blocking", 0.5) * item.get("uncertainty", 0.5)
                 / max(0.01, item.get("cost", 1.0)))
        ranked.append({**item, "priority": round(score, 6)})
    return sorted(ranked, key=lambda r: -r["priority"])

# ------------------------------------------------ 10. epistemic calibration

def calibration(preds: list[float], outcomes: list[int], bins: int = 10) -> dict:
    """Brier, log-loss, ECE with explicit denominator and base rate."""
    n = len(preds)
    if n == 0 or n != len(outcomes):
        raise ValueError("preds/outcomes must be non-empty and equal length")
    if isinstance(bins, bool) or not isinstance(bins, int) or bins < 1:
        raise ValueError("bins must be an integer >= 1")
    for p in preds:
        if not (isinstance(p, (int, float)) and not isinstance(p, bool)
                and 0.0 <= p <= 1.0):
            raise ValueError("preds must be probabilities in 0..1")
    for y in outcomes:
        if y not in (0, 1) or isinstance(y, bool):
            raise ValueError("outcomes must be 0 or 1")
    eps = 1e-12
    brier = _mean([(p - y) ** 2 for p, y in zip(preds, outcomes)])
    logloss = -_mean([y * math.log(max(eps, p)) +
                      (1 - y) * math.log(max(eps, 1 - p))
                      for p, y in zip(preds, outcomes)])
    base = _mean(outcomes)
    base_brier = _mean([(base - y) ** 2 for y in outcomes])
    bin_rows, ece = [], 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(preds)
               if lo <= p < hi or (b == bins - 1 and p == 1.0)]
        if not idx:
            continue
        conf, acc = _mean([preds[i] for i in idx]), _mean([outcomes[i] for i in idx])
        ece += len(idx) / n * abs(conf - acc)
        bin_rows.append({"bin": [round(lo, 2), round(hi, 2)], "n": len(idx),
                         "confidence": round(conf, 6), "accuracy": round(acc, 6)})
    return {"brier": round(brier, 6), "log_loss": round(logloss, 6) + 0.0,
            "ece": round(ece, 6), "base_rate": round(base, 6),
            "base_rate_brier": round(base_brier, 6),
            "brier_skill_vs_base": round(1 - brier / base_brier, 6) if base_brier else 0.0,
            "bins": bin_rows, "denominator": n}

def recalibrate(train_preds, train_outcomes, preds, bins: int = 10) -> list[float]:
    """Isotonic-ish bin mapping learned on train, applied to preds."""
    if len(train_preds) != len(train_outcomes):
        raise ValueError("train preds/outcomes must be equal length")
    if isinstance(bins, bool) or not isinstance(bins, int) or bins < 1:
        raise ValueError("bins must be an integer >= 1")
    for p in list(train_preds) + list(preds):
        if not (isinstance(p, (int, float)) and not isinstance(p, bool)
                and 0.0 <= p <= 1.0):
            raise ValueError("preds must be probabilities in 0..1")
    for y in train_outcomes:
        if y not in (0, 1) or isinstance(y, bool):
            raise ValueError("outcomes must be 0 or 1")
    mapping = []
    global_rate = _mean(train_outcomes) if train_outcomes else 0.5
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        ys = [y for p, y in zip(train_preds, train_outcomes)
              if lo <= p < hi or (b == bins - 1 and p == 1.0)]
        # Laplace smoothing toward global rate
        mapping.append((sum(ys) + 2 * global_rate) / (len(ys) + 2))
    # enforce monotonicity (pool-adjacent-violators, simple forward max)
    for i in range(1, bins):
        mapping[i] = max(mapping[i], mapping[i - 1])
    return [_clip(mapping[max(0, min(bins - 1, int(p * bins)))], 0.001, 0.999) for p in preds]

# ------------------------------------------------- 11. dependency impact

def dependency_impact(deps: dict[str, list[str]], changed: str,
                      criticality: dict[str, float] | None = None) -> dict:
    """deps: node -> nodes it depends on. Impact = reverse reachability
    from `changed`, weighted by criticality; plus longest chain depth."""
    criticality = criticality or {}
    reverse: dict[str, list[str]] = defaultdict(list)
    for node, ds in deps.items():
        for d in ds:
            reverse[d].append(node)
    seen, depth, queue = {changed}, {changed: 0}, deque([changed])
    while queue:
        cur = queue.popleft()
        for nxt in reverse.get(cur, []):
            if nxt not in seen:
                seen.add(nxt)
                depth[nxt] = depth[cur] + 1
                queue.append(nxt)
    impacted = sorted(seen - {changed})
    direct = sorted(set(reverse.get(changed, [])))
    return {"changed": changed, "impacted": impacted,
            "direct_dependents": direct,
            "blast_radius": len(impacted),
            "weighted_impact": round(sum(criticality.get(n, 1.0)
                                         for n in impacted), 6),
            "max_depth": max(depth.values(), default=0),
            "denominator": len(deps)}

def critical_path(deps: dict[str, list[str]],
                  durations: dict[str, float]) -> dict:
    memo: dict[str, tuple[float, list[str]]] = {}
    def solve(node, seen):
        if node in memo:
            return memo[node]
        if node in seen:
            return (0.0, [])
        best = (0.0, [])
        for d in deps.get(node, []):
            cand = solve(d, seen | {node})
            if cand[0] > best[0]:
                best = cand
        memo[node] = (best[0] + durations.get(node, 1.0), best[1] + [node])
        return memo[node]
    results = [solve(n, set()) for n in deps]
    total, path = max(results, default=(0.0, []))
    return {"path": path, "total_duration": round(total, 6),
            "denominator": len(deps)}

# ------------------------------------------------------- 12. observability

class Observability:
    """Structured spans + counters; summary with latency percentiles."""

    def __init__(self):
        self.spans: list[dict] = []
        self.counters: Counter = Counter()

    def record(self, name: str, duration_ms: float, ok: bool = True,
               **tags) -> None:
        self.spans.append({"name": name, "duration_ms": float(duration_ms),
                           "ok": bool(ok), "tags": tags,
                           "ts": time.time()})
        self.counters[name] += 1
        if not ok:
            self.counters[f"{name}.error"] += 1

    def incr(self, name: str, by: int = 1) -> None:
        self.counters[name] += by

    def summary(self) -> dict:
        by_name: dict[str, list[dict]] = defaultdict(list)
        for s in self.spans:
            by_name[s["name"]].append(s)
        ops = {}
        for name, spans in by_name.items():
            lat = sorted(s["duration_ms"] for s in spans)
            ops[name] = {
                "n": len(spans),
                "error_rate": round(sum(not s["ok"] for s in spans) / len(spans), 6),
                "p50_ms": round(_quantile(lat, 0.50), 3),
                "p95_ms": round(_quantile(lat, 0.95), 3),
                "max_ms": round(lat[-1], 3),
            }
        return {"operations": ops, "counters": dict(self.counters),
                "denominator": len(self.spans)}
