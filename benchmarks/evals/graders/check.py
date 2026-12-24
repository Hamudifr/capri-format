"""Deterministic grader: required present, forbidden absent."""
def grade(task, chosen):
    return dict(passed=all(r in chosen for r in task["required"])
                and not any(f in chosen for f in task["forbidden"]),
                stale_violation=any(f in chosen for f in task["forbidden"]))
