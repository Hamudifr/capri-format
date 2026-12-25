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
    if not isinstance(x, (int, float)) or isinstance(x, bool) \
            or x != x or x in (float("inf"), float("-inf")):
        return lo  # NaN/inf fail closed, never open
    return max(lo, min(hi, x))

def _is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) \
        and x == x and x not in (float("inf"), float("-inf"))

def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)

def _materialize(x, name="input"):
    """Accept generators/iterables everywhere a list is expected;
    strings/dicts are not item sequences here."""
    if isinstance(x, (str, bytes, dict)):
        raise ValueError(f"{name} must be a sequence, not {type(x).__name__}")
    try:
        return list(x)
    except TypeError as exc:
        raise ValueError(f"{name} must be iterable") from exc

def _str_seq(x, name="items"):
    if isinstance(x, (str, bytes, dict)):
        raise ValueError(f"{name} must be a sequence of strings")
    try:
        items = list(x)
    except TypeError as exc:
        raise ValueError(f"{name} must be a sequence of strings") from exc
    if any(not isinstance(i, str) or not i for i in items):
        raise ValueError(f"{name} entries must be non-empty strings")
    return items

def _valid_k(k):
    if k is None:
        return 0
    if not _is_int(k) or k < 0:
        raise ValueError("k must be an integer >= 0")
    return k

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
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    # Unicode letters/digits: café / 東京 tokenise instead of vanishing.
    return [_stem(t) for t in re.findall(r"[^\W_]+", text.lower(), re.UNICODE)]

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
        if not _is_int(dim) or not 16 <= dim <= 65536:
            raise ValueError("dim must be an integer in 16..65536")
        self.dim = dim
        self.idf: dict[str, float] = {}
        self.n_docs = 0

    def fit(self, corpus: list[str]) -> "HashingEmbedder":
        corpus = _materialize(corpus, "corpus")
        if any(not isinstance(d, str) for d in corpus):
            raise ValueError("corpus entries must be strings")
        df: Counter = Counter()
        for doc in corpus:
            for feat in {f for f, _ in _features(doc)}:
                df[feat] += 1
        self.n_docs = len(corpus)
        self.idf = {f: math.log((1 + self.n_docs) / (1 + c)) + 1.0
                    for f, c in df.items()}
        return self

    def embed(self, text: str) -> list[float]:
        if not isinstance(text, str):
            raise ValueError("text must be a string")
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
        """True cosine: length-checked, finite-checked, norm-divided,
        clamped to [-1, 1]; zero vectors score 0.0 (fail closed)."""
        a, b = _materialize(a, "a"), _materialize(b, "b")
        if len(a) != len(b):
            raise ValueError("cosine vectors must have equal length")
        if any(not _is_num(x) for x in a + b):
            raise ValueError("cosine vectors must be finite numbers")
        na = math.sqrt(sum(x * x for x in a))
        nb = math.sqrt(sum(y * y for y in b))
        if na == 0.0 or nb == 0.0:
            return 0.0
        return max(-1.0, min(1.0, sum(x * y for x, y in zip(a, b)) / (na * nb)))

class TfidfIndex:
    """Semantic index over documents; search returns scored hits."""

    def __init__(self, dim: int = 512):
        self.embedder = HashingEmbedder(dim)
        self.docs: list[tuple[str, str]] = []
        self.vecs: list[list[float]] = []

    def add(self, doc_id: str, text: str) -> None:
        if not isinstance(doc_id, str) or not doc_id or not isinstance(text, str):
            raise ValueError("doc_id must be a non-empty string and text a string")
        self.docs = [(d, t) for d, t in self.docs if d != doc_id]
        self.docs.append((doc_id, text))
        self.vecs = []  # stale index: force rebuild on next search

    def build(self) -> "TfidfIndex":
        self.embedder.fit([t for _, t in self.docs])
        self.vecs = [self.embedder.embed(t) for _, t in self.docs]
        return self

    def search(self, query: str, k: int = 5) -> list[dict]:
        k = _valid_k(k)
        if k == 0 or not isinstance(query, str) or not tokenize(query):
            return []  # empty/tokenless query matches nothing
        if len(self.vecs) != len(self.docs):
            self.build()
        q = self.embedder.embed(query)
        scored = sorted(
            ({"id": d, "score": round(self.embedder.cosine(q, v), 6)}
             for (d, _), v in zip(self.docs, self.vecs)),
            key=lambda r: (-r["score"], r["id"]))
        return scored[:k]

def keyword_baseline_search(docs, query, k=5):
    """Exact-token-overlap baseline (no stemming/synonyms/ngrams).
    Score is distinct query-term coverage in 0..1."""
    k = _valid_k(k)
    if k == 0 or not isinstance(query, str):
        return []
    q = set(re.findall(r"[^\W_]+", query.lower(), re.UNICODE))
    if not q:
        return []
    scored = []
    for doc_id, text in _materialize(docs, "docs"):
        if not isinstance(doc_id, str) or not isinstance(text, str):
            raise ValueError("docs must be (id, text) string pairs")
        toks = set(re.findall(r"[^\W_]+", text.lower(), re.UNICODE))
        score = len(toks & q) / len(q)
        scored.append({"id": doc_id, "score": round(score, 6)})
    return sorted(scored, key=lambda r: (-r["score"], r["id"]))[:k]

# ------------------------------------------------------- 2. sufficiency

def sufficiency(evidence: list[dict], required_facets: list[str],
                threshold: float = 0.7) -> dict:
    """evidence items: {facets:[..], quality:0..1, age_days:float}.
    Score = facet coverage weighted by best quality*recency per facet,
    discounted when all evidence is one source (no diversity).
    Fail-closed: invalid quality/age/facets contribute nothing;
    duplicate required facets count once."""
    if not _is_num(threshold) or not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be finite in 0..1")
    required = list(dict.fromkeys(_str_seq(required_facets, "required_facets")))
    evidence = _materialize(evidence, "evidence")
    if not required:
        return {"score": 1.0, "sufficient": True, "missing": [],
                "covered": [], "denominator": 0}
    best: dict[str, float] = {}
    sources = set()
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        src = ev.get("source", "default")
        sources.add(src if isinstance(src, str) else repr(src))
        age = ev.get("age_days", 0.0)
        if not _is_num(age) or age < 0:
            continue
        recency = math.exp(-age / 90.0)
        strength = _clip(ev.get("quality", 0.5)) * recency
        facets = ev.get("facets", [])
        if isinstance(facets, (str, bytes, dict)):
            continue
        try:
            facets = list(facets)
        except TypeError:
            continue
        for f in facets:
            if isinstance(f, str):
                best[f] = max(best.get(f, 0.0), strength)
    covered = [f for f in required if best.get(f, 0.0) >= 0.5]
    missing = [f for f in required if f not in covered]
    raw = _mean([best.get(f, 0.0) for f in required])
    diversity = 1.0 if len(sources) >= 2 or len(evidence) <= 1 else 0.85
    score = _clip(raw * diversity)
    return {"score": round(score, 6), "sufficient": score >= threshold and not missing,
            "missing": missing, "covered": covered,
            "denominator": len(required),
            "n_evidence": len(evidence), "n_sources": len(sources)}

# ------------------------------------------------------------- 3. regret

class RegretTracker:
    """Log (policy, chosen utility, oracle utility); regret = oracle-chosen."""

    def __init__(self):
        self.rows: list[dict] = []

    def record(self, policy: str, chosen: float, oracle: float,
               predicted: float | None = None) -> float:
        if not isinstance(policy, str) or not policy:
            raise ValueError("policy must be a non-empty string")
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
    trace = _materialize(trace, "trace")
    if not isinstance(reward_model, dict) or not isinstance(intervention, dict):
        raise ValueError("reward_model/intervention must be dicts")
    for v in reward_model.values():
        _finite(v, "reward_model value")
    if "policy" in intervention and not isinstance(intervention["policy"], dict):
        raise ValueError("intervention policy must be a dict")
    for step in trace:
        if not isinstance(step, dict) or not {"state", "action", "reward"} <= set(step):
            raise ValueError("trace steps need state/action/reward")
        _finite(step["reward"], "reward")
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
    runs = _materialize(runs, "runs")
    pts: list[tuple[float, float]] = []
    run_means = []
    total_samples = 0
    for run in runs:
        if not isinstance(run, dict):
            raise ValueError("runs must be dicts")
        samples = [_finite(x, "sample")
                   for x in _materialize(run.get("samples", []), "samples")]
        total_samples += len(samples)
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
            "denominator": total_samples,
            "mean": round(mean, 6), "std": round(math.sqrt(var), 6),
            "p10": round(wq(0.10), 6), "p50": round(wq(0.50), 6),
            "p90": round(wq(0.90), 6),
            "between_run_std": round(math.sqrt(
                _mean([(m - _mean(run_means)) ** 2 for m in run_means])), 6),
            "run_means": [round(m, 6) for m in run_means]}

# ------------------------------------------------- 6. diagnostics / health

def health(checks: list[dict]) -> dict:
    """checks: [{name, value, warn, fail, direction, weight}]. Score 100
    minus weighted penalties. Fail-closed: unknown direction,
    non-finite/bool values, invalid warn/fail ordering and invalid
    weights are failing checks; score is always finite in 0..100."""
    checks = _materialize(checks, "checks")
    if not checks:
        return {"score": 100.0, "status": "ok", "failing": [], "denominator": 0}
    def weight_of(c):
        w = c.get("weight", 1.0) if isinstance(c, dict) else None
        return w if _is_num(w) and w > 0 else None
    total_w = sum(w for c in checks if (w := weight_of(c)) is not None) or 1.0
    penalty, failing = 0.0, []
    for c in checks:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            failing.append({"name": repr(c)[:40], "value": None, "severity": "fail"})
            penalty += 1.0 / total_w
            continue
        w = weight_of(c)
        v, warn, fail = c.get("value"), c.get("warn"), c.get("fail")
        direction = c.get("direction", "lower_better")
        valid = (w is not None and direction in ("lower_better", "higher_better")
                 and all(_is_num(x) for x in (v, warn, fail))
                 and (warn < fail if direction == "lower_better" else warn > fail))
        if not valid:
            failing.append({"name": c["name"], "value": v, "severity": "fail"})
            penalty += (w or 1.0) / total_w
            continue
        badness = 0.0
        if direction == "lower_better":
            if v >= fail: badness = 1.0
            elif v >= warn: badness = 0.5 + 0.5 * (v - warn) / (fail - warn)
        else:
            if v <= fail: badness = 1.0
            elif v <= warn: badness = 0.5 + 0.5 * (warn - v) / (warn - fail)
        if badness:
            failing.append({"name": c["name"], "value": v,
                            "severity": "fail" if badness >= 1.0 else "warn"})
        penalty += badness * w / total_w
    score = round(max(0.0, min(100.0, 100.0 * (1.0 - penalty))), 2)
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
        for hist in _materialize(histories, "histories"):
            hist = _materialize(hist, "history")
            if not hist:
                continue
            cleaned = []
            for item in hist:
                if not (isinstance(item, (list, tuple)) and len(item) == 2
                        and isinstance(item[0], str) and item[0]
                        and _is_num(item[1]) and item[1] >= 0):
                    raise ValueError("history entries must be (stage, finite hours >= 0)")
                cleaned.append((item[0], float(item[1])))
            self.n_histories += 1
            self.starts[cleaned[0][0]] += 1
            for (stage, dur), nxt in zip(cleaned, cleaned[1:] + [("<end>", 0.0)]):
                self.trans[stage][nxt[0]] += 1
                self.durations[stage].append(dur)
        return self

    def predict_next(self, stage: str) -> dict:
        if not isinstance(stage, str):
            raise ValueError("stage must be a string")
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
        if not _is_int(max_steps) or not 0 <= max_steps <= 10000:
            raise ValueError("max_steps must be an integer in 0..10000")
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

def _flatten_tree(tree: dict) -> list[tuple[dict, list[str]]]:
    if not isinstance(tree, dict):
        raise ValueError("tree must be a dict")
    flat: list[tuple[dict, list[str]]] = []
    seen_ids: set[str] = set()
    seen_objs: set[int] = set()
    stack: list[tuple[dict, list[str]]] = [(tree, [])]
    order: list[tuple[dict, list[str]]] = []
    while stack:
        node, ancestors = stack.pop()
        if not isinstance(node, dict) or id(node) in seen_objs:
            raise ValueError("tree contains a cycle or shared node")
        seen_objs.add(id(node))
        if not isinstance(node.get("id"), str) or not node["id"] \
                or not isinstance(node.get("text"), str):
            raise ValueError("tree nodes need string id and text")
        if node["id"] in seen_ids:
            raise ValueError("duplicate tree node id")
        seen_ids.add(node["id"])
        children = node.get("children", [])
        if isinstance(children, (str, bytes, dict)) or not isinstance(children, (list, tuple)):
            raise ValueError("children must be a list")
        order.append((node, ancestors))
        for ch in reversed(children):
            stack.append((ch, ancestors + [node["id"]]))
    return order

def compress_hierarchy(tree: dict, query: str, token_budget: int) -> dict:
    """tree: {id, text, children:[...]}. Greedy select nodes by query
    relevance per token, always keeping ancestors of selected nodes.
    Cycles/duplicate ids/invalid budgets are rejected, not recursed."""
    if not _is_int(token_budget) or token_budget < 0:
        raise ValueError("token_budget must be an integer >= 0")
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    emb = HashingEmbedder(256)
    flat = _flatten_tree(tree)
    emb.fit([n["text"] for n, _ in flat] + [query])
    q = emb.embed(query)
    total_tokens = sum(max(1, len(n["text"].split())) for n, _ in flat)
    scored = []
    for node, ancestors in flat:
        toks = max(1, len(node["text"].split()))
        rel = max(0.0, emb.cosine(q, emb.embed(node["text"])))
        scored.append((rel / math.sqrt(toks), rel, node, ancestors, toks))
    scored.sort(key=lambda r: (-r[0], r[2]["id"]))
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
    if not _is_int(token_budget) or token_budget < 0:
        raise ValueError("token_budget must be an integer >= 0")
    ids, used = [], 0
    for node, _anc in _flatten_tree(tree):
        toks = max(1, len(node["text"].split()))
        if used + toks <= token_budget:
            ids.append(node["id"]); used += toks
    return {"selected_ids": ids, "tokens_used": used}

# -- 9. decomposition/inheritance/uncertainty/causal/boundaries/open-q --

def decompose(goal: str, subtasks: list[dict]) -> dict:
    """subtasks: [{name, effort, uncertainty:0..1, depends_on:[names]}].
    Returns plan with total effort, critical path, propagated
    uncertainty, and explicit missing-dependency / cycle flags."""
    if not isinstance(goal, str):
        raise ValueError("goal must be a string")
    subtasks = _materialize(subtasks, "subtasks")
    for s_ in subtasks:
        if not isinstance(s_, dict) or not isinstance(s_.get("name"), str) or not s_["name"]:
            raise ValueError("subtasks need a non-empty name")
        if _finite(s_.get("effort", 1.0), "effort") < 0:
            raise ValueError("effort must be >= 0")
        if not 0.0 <= _finite(s_.get("uncertainty", 0.0), "uncertainty") <= 1.0:
            raise ValueError("uncertainty must be in 0..1")
        _str_seq(s_.get("depends_on", []), "depends_on")
    names = [s_["name"] for s_ in subtasks]
    if len(names) != len(set(names)):
        raise ValueError("duplicate subtask name")
    by_name = {s_["name"]: s_ for s_ in subtasks}
    missing = sorted({d for s_ in subtasks for d in s_.get("depends_on", [])
                      if d not in by_name})
    memo: dict[str, float] = {}
    has_cycle = False
    def crit(name, stack):
        nonlocal has_cycle
        if name in stack:
            has_cycle = True
            return 0.0
        if name in memo:
            return memo[name]
        s_ = by_name[name]
        deps = [d for d in s_.get("depends_on", []) if d in by_name]
        value = s_.get("effort", 1.0) + max(
            (crit(d, stack | {name}) for d in deps), default=0.0)
        if not has_cycle:
            memo[name] = value
        return value
    total_effort = sum(s_.get("effort", 1.0) for s_ in subtasks) or 1.0
    var = sum((s_.get("effort", 1.0) / total_effort) ** 2 *
              s_.get("uncertainty", 0.0) ** 2 for s_ in subtasks)
    return {"goal": goal, "n_subtasks": len(subtasks),
            "total_effort": total_effort,
            "critical_path_effort": round(max((crit(s_["name"], set())
                                               for s_ in subtasks), default=0.0), 6),
            "propagated_uncertainty": round(math.sqrt(var), 6),
            "missing_dependencies": missing, "has_cycle": has_cycle,
            "denominator": len(subtasks)}

def inherit_constraints(parent: dict, child: dict) -> dict:
    """Child inherits parent constraints; child may tighten, never loosen
    numeric caps (min) or drop forbidden items (union). Non-finite /
    bool / string-typed constraint values are conflicts that keep the
    parent value (fail closed), never silently adopted."""
    if not isinstance(parent, dict) or not isinstance(child, dict):
        raise ValueError("parent/child constraints must be dicts")
    merged = dict(parent)
    conflicts = []
    def is_list(v):
        return isinstance(v, (list, tuple, set, frozenset))
    for key, val in child.items():
        if not isinstance(key, str):
            conflicts.append({"key": repr(key), "parent": None,
                              "child_tried": val, "kept": None})
            continue
        if key not in merged:
            # A brand-new constraint must itself be sane.
            if isinstance(val, float) and not _is_num(val):
                conflicts.append({"key": key, "parent": None,
                                  "child_tried": val, "kept": None})
                continue
            if isinstance(val, (str, bytes)) and key.startswith(
                    ("allowed", "allowlist", "forbidden")):
                conflicts.append({"key": key, "parent": None,
                                  "child_tried": val, "kept": None})
                continue
            merged[key] = val
        elif isinstance(val, bool) or isinstance(merged[key], bool):
            if val != merged[key] or type(val) is not type(merged[key]):
                conflicts.append({"key": key, "parent": merged[key],
                                  "child_tried": val, "kept": merged[key]})
        elif _is_num(val) and _is_num(merged[key]):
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
        elif is_list(val) and is_list(merged[key]):
            try:
                child_set, parent_set = set(val), set(merged[key])
            except TypeError:
                conflicts.append({"key": key, "parent": merged[key],
                                  "child_tried": val, "kept": merged[key]})
                continue
            if key.startswith(("allowed", "allowlist")):
                kept = sorted(parent_set & child_set, key=repr)
                if child_set - parent_set:
                    conflicts.append({"key": key, "parent": sorted(parent_set, key=repr),
                                      "child_tried": sorted(child_set, key=repr),
                                      "kept": kept})
                merged[key] = kept
            else:
                merged[key] = sorted(parent_set | child_set, key=repr)
        elif val != merged[key]:
            conflicts.append({"key": key, "parent": merged[key],
                              "child_tried": val, "kept": merged[key]})
    return {"constraints": merged, "conflicts": conflicts,
            "denominator": len(set(parent) | set(child))}

def uncertainty_interval(estimates: list[float], z: float = 1.96) -> dict:
    if not _is_num(z) or z < 0:
        raise ValueError("z must be finite and >= 0")
    estimates = _materialize(estimates, "estimates")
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
    if not isinstance(source, str) or not isinstance(target, str):
        raise ValueError("source/target must be strings")
    edges = _materialize(edges, "edges")
    adj: dict[str, list[tuple[str, float]]] = defaultdict(list)
    for edge in edges:
        if not (isinstance(edge, (list, tuple)) and len(edge) == 3
                and isinstance(edge[0], str) and isinstance(edge[1], str)):
            raise ValueError("edges must be (source, target, coefficient)")
        a, b, coef = edge
        adj[a].append((b, _finite(coef, "coefficient")))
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
    action: {scope, tags:[], cost}. Fail-closed on unknown scope,
    string-typed lists, and non-finite/negative cost or max_cost."""
    reasons = []
    if not isinstance(action, dict) or not isinstance(boundaries, dict):
        return {"allowed": False, "reasons": ["action/boundaries must be dicts"]}
    def str_list(v):
        if isinstance(v, (str, bytes, dict)):
            return None
        try:
            items = list(v)
        except TypeError:
            return None
        return items if all(isinstance(i, str) for i in items) else None
    allowed_scopes = str_list(boundaries.get("allowed_scopes", []))
    if allowed_scopes is None:
        reasons.append("allowed_scopes is not a list of strings")
    elif action.get("scope") not in allowed_scopes:
        reasons.append(f"scope {action.get('scope')!r} not allowed")
    tags = str_list(action.get("tags", []))
    forbidden = str_list(boundaries.get("forbidden", []))
    if tags is None or forbidden is None:
        reasons.append("tags/forbidden are not lists of strings")
    else:
        hit = set(tags) & set(forbidden)
        if hit:
            reasons.append(f"forbidden tags: {sorted(hit)}")
    cost = action.get("cost", 0)
    max_cost = boundaries.get("max_cost", math.inf)
    if not _is_num(cost) or cost < 0:
        reasons.append("cost is not a finite number >= 0")
    elif max_cost != math.inf and (not _is_num(max_cost) or max_cost < 0):
        reasons.append("max_cost is not a finite number >= 0")
    elif cost > max_cost:
        reasons.append("cost exceeds max_cost")
    return {"allowed": not reasons, "reasons": reasons}

def rank_open_questions(questions: list[dict]) -> list[dict]:
    """questions: [{q, blocking:0..1, uncertainty:0..1, cost:>0}].
    Priority = blocking * uncertainty / cost (value of information)."""
    ranked = []
    for item in _materialize(questions, "questions"):
        if not isinstance(item, dict):
            raise ValueError("questions must be dicts")
        blocking = item.get("blocking", 0.5)
        uncertainty = item.get("uncertainty", 0.5)
        cost = item.get("cost", 1.0)
        if not (_is_num(blocking) and 0.0 <= blocking <= 1.0
                and _is_num(uncertainty) and 0.0 <= uncertainty <= 1.0
                and _is_num(cost) and cost > 0):
            raise ValueError("blocking/uncertainty must be in 0..1 and cost > 0")
        score = blocking * uncertainty / max(0.01, cost)
        ranked.append({**item, "priority": round(score, 6)})
    return sorted(ranked, key=lambda r: -r["priority"])

# ------------------------------------------------ 10. epistemic calibration

def calibration(preds: list[float], outcomes: list[int], bins: int = 10) -> dict:
    """Brier, log-loss, ECE with explicit denominator and base rate."""
    preds = _materialize(preds, "preds")
    outcomes = _materialize(outcomes, "outcomes")
    n = len(preds)
    if n == 0 or n != len(outcomes):
        raise ValueError("preds/outcomes must be non-empty and equal length")
    if not _is_int(bins) or not 1 <= bins <= 1000:
        raise ValueError("bins must be an integer in 1..1000")
    for p in preds:
        if not (isinstance(p, (int, float)) and not isinstance(p, bool)
                and 0.0 <= p <= 1.0):
            raise ValueError("preds must be probabilities in 0..1")
    for y in outcomes:
        if not _is_int(y) or y not in (0, 1):
            raise ValueError("outcomes must be integer 0 or 1")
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
    train_preds = _materialize(train_preds, "train_preds")
    train_outcomes = _materialize(train_outcomes, "train_outcomes")
    preds = _materialize(preds, "preds")
    if len(train_preds) != len(train_outcomes):
        raise ValueError("train preds/outcomes must be equal length")
    if not _is_int(bins) or not 1 <= bins <= 1000:
        raise ValueError("bins must be an integer in 1..1000")
    for p in list(train_preds) + list(preds):
        if not (isinstance(p, (int, float)) and not isinstance(p, bool)
                and 0.0 <= p <= 1.0):
            raise ValueError("preds must be probabilities in 0..1")
    for y in train_outcomes:
        if not _is_int(y) or y not in (0, 1):
            raise ValueError("outcomes must be integer 0 or 1")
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
    if not isinstance(deps, dict) or not isinstance(changed, str):
        raise ValueError("deps must be a dict and changed a string")
    criticality = criticality or {}
    if not isinstance(criticality, dict) or any(
            not _is_num(v) or v < 0 for v in criticality.values()):
        raise ValueError("criticality values must be finite and >= 0")
    reverse: dict[str, list[str]] = defaultdict(list)
    for node, ds in deps.items():
        if not isinstance(node, str):
            raise ValueError("dependency nodes must be strings")
        for d in _str_seq(ds, "dependencies"):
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
    if not isinstance(deps, dict) or not isinstance(durations, dict):
        raise ValueError("deps/durations must be dicts")
    for node, ds in deps.items():
        if not isinstance(node, str):
            raise ValueError("dependency nodes must be strings")
        _str_seq(ds, "dependencies")
    for v in durations.values():
        if not _is_num(v) or v < 0:
            raise ValueError("durations must be finite and >= 0")
    memo: dict[str, tuple[float, list[str]]] = {}
    has_cycle = False
    def solve(node, stack):
        nonlocal has_cycle
        if node in stack:
            has_cycle = True
            return (0.0, [])
        if node in memo:
            return memo[node]
        best = (0.0, [])
        for d in deps.get(node, []):
            cand = solve(d, stack | {node})
            if cand[0] > best[0]:
                best = cand
        result = (best[0] + durations.get(node, 1.0), best[1] + [node])
        if not has_cycle:
            memo[node] = result
        return result
    results = [solve(n, set()) for n in deps]
    total, path = max(results, default=(0.0, []))
    return {"path": path, "total_duration": round(total, 6),
            "has_cycle": has_cycle, "denominator": len(deps)}

# ------------------------------------------------------- 12. observability

class Observability:
    """Structured spans + counters; summary with latency percentiles."""

    def __init__(self):
        self.spans: list[dict] = []
        self.counters: Counter = Counter()

    def record(self, name: str, duration_ms: float, ok: bool = True,
               **tags) -> None:
        if not isinstance(name, str) or not name:
            raise ValueError("name must be a non-empty string")
        if not _is_num(duration_ms) or duration_ms < 0:
            raise ValueError("duration_ms must be finite and >= 0")
        if not isinstance(ok, bool):
            raise ValueError("ok must be a bool")
        self.spans.append({"name": name, "duration_ms": float(duration_ms),
                           "ok": ok, "tags": tags,
                           "ts": time.time()})
        self.counters[name] += 1
        if not ok:
            self.counters[f"{name}.error"] += 1

    def incr(self, name: str, by: int = 1) -> None:
        if not isinstance(name, str) or not name or not _is_int(by):
            raise ValueError("counter name must be a string and by an integer")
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
