#!/usr/bin/env python3
"""Synthetic API response tests; no GitHub credentials required."""
import copy
import importlib.util
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "scripts/check-qualification-run.py"
spec = importlib.util.spec_from_file_location("qualification", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
commit = "a" * 40
run = {"id": 123, "run_attempt": 2, "head_sha": commit,
       "repository": {"full_name": "gstammw/roamwatch"},
       "head_repository": {"full_name": "gstammw/roamwatch"},
       "path": ".github/workflows/checks.yml", "event": "workflow_dispatch",
       "status": "completed", "conclusion": "success"}
required = {"multiarch-index": module.INDEX_STEPS}
for arch, (runner, machine) in module.ARCHES.items():
    required[f"source ({arch}, {runner}, {machine})"] = module.SOURCE_STEPS
    required[f"compose-relay ({arch}, {runner}, {machine})"] = module.PAIR_STEPS
jobs = {"total_count": 5, "jobs": [
    {"name": name, "run_id": 123, "run_attempt": 2, "head_sha": commit,
     "status": "completed", "conclusion": "success",
     "steps": [{"name": step, "status": "completed", "conclusion": "success"}
               for step in steps]} for name, steps in required.items()
]}
result = module.verify(run, jobs, commit, 123, 2)
assert result["qualification_verified"] and not result["publication_authorized"]
print("PASS: complete qualification metadata; publication not authorized")


def rejected(label, change):
    r, j = copy.deepcopy(run), copy.deepcopy(jobs)
    change(r, j)
    try:
        module.verify(r, j, commit, 123, 2)
    except ValueError:
        print(f"PASS: {label} rejected")
    else:
        raise AssertionError(f"Accepted {label}")


rejected("push-only run", lambda r, j: r.update(event="push"))
rejected("failed run", lambda r, j: r.update(conclusion="failure"))
rejected("wrong run attempt", lambda r, j: r.update(run_attempt=1))
rejected("fork source", lambda r, j: r.update(head_repository={"full_name": "other/roamwatch"}))
rejected("wrong workflow", lambda r, j: r.update(path=".github/workflows/other.yml"))
rejected("wrong source revision", lambda r, j: r.update(head_sha="b" * 40))
rejected("missing job", lambda r, j: j["jobs"].pop())
rejected("mixed job attempt", lambda r, j: j["jobs"][-1].update(run_attempt=1))
rejected("skipped security gate", lambda r, j: next(
    s for s in j["jobs"][-1]["steps"] if s["name"] == "Enforce observer image severity threshold"
).update(conclusion="skipped"))
rejected("skipped export", lambda r, j: next(
    s for s in j["jobs"][-1]["steps"] if s["name"] == "Export verified pair to runner-local OCI archives"
).update(conclusion="skipped"))
