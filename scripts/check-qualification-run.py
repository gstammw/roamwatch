#!/usr/bin/env python3
"""Read-only check of GitHub Actions qualification run and exact run attempt.

Uses gh's authenticated API; no package credentials or registry operations.
"""
import argparse
import json
import re
import subprocess
import sys

REPO = "gstammw/roamwatch"
WORKFLOW = ".github/workflows/checks.yml"
ARCHES = {"amd64": ("ubuntu-24.04", "x86_64"),
          "arm64": ("ubuntu-24.04-arm", "aarch64")}
PAIR_STEPS = (
    "Stage and verify both native OCI images",
    "Exercise relay on the exact staged pair",
    "Scan monitor immutable image",
    "Preserve monitor raw scan and identity",
    "Enforce monitor image severity threshold",
    "Scan observer immutable image",
    "Preserve observer raw scan and identity",
    "Enforce observer image severity threshold",
    "Require both security gates before export",
    "Export verified pair to runner-local OCI archives",
    "Remove temporary registries and local archives",
)
SOURCE_STEPS = (
    "Run python3 scripts/check-source.py --history HEAD",
    "Complete unprivileged regression",
    "Root-only staging regression (isolated runner)",
    "Run sh tests/check-ap-events.sh >/dev/null",
    "Run sh tests/check-docker-context.sh",
)
INDEX_STEPS = ("Run sh tests/check-multiarch-index.sh",
               "Test read-only GHCR candidate preflight")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(run, jobs, commit, run_id, attempt):
    require(run.get("id") == run_id and run.get("run_attempt") == attempt,
            "Unexpected run or attempt")
    require(run.get("head_sha") == commit and run.get("path") == WORKFLOW
            and run.get("repository", {}).get("full_name") == REPO
            and run.get("head_repository", {}).get("full_name") == REPO,
            "Unexpected source, workflow or repository")
    require(run.get("event") == "workflow_dispatch",
            "A manually dispatched qualification is required")
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "Qualification run has not passed")
    require(jobs.get("total_count") == 5 and len(jobs.get("jobs", [])) == 5,
            "Expected exactly five qualification jobs")
    required = {"multiarch-index": INDEX_STEPS}
    for arch, (runner, machine) in ARCHES.items():
        required[f"source ({arch}, {runner}, {machine})"] = SOURCE_STEPS
        required[f"compose-relay ({arch}, {runner}, {machine})"] = PAIR_STEPS
    seen = set()
    for job in jobs["jobs"]:
        name = job.get("name")
        require(name in required and name not in seen, "Unexpected or duplicate job")
        seen.add(name)
        require(job.get("run_id") == run_id and job.get("run_attempt") == attempt
                and job.get("head_sha") == commit and job.get("status") == "completed"
                and job.get("conclusion") == "success",
                f"Job identity or conclusion mismatch: {name}")
        for step in required[name]:
            matches = [s for s in job.get("steps", []) if s.get("name") == step]
            require(len(matches) == 1 and matches[0].get("status") == "completed"
                    and matches[0].get("conclusion") == "success",
                    f"Missing or unsuccessful required step: {name}: {step}")
    require(seen == set(required), "Incomplete qualification jobs")
    return {"source_commit": commit, "run_id": run_id, "run_attempt": attempt,
            "qualification_verified": True, "publication_authorized": False}


def fetch(path):
    raw = subprocess.check_output(["gh", "api", "--hostname", "github.com",
                                   "-H", "Accept: application/vnd.github+json", path])
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"[0-9a-f]{40}", args.commit) and args.run_id > 0
                and args.run_attempt > 0, "Invalid run selection")
        base = f"repos/{REPO}/actions/runs/{args.run_id}/attempts/{args.run_attempt}"
        run = fetch(base)
        jobs = fetch(base + "/jobs?per_page=100")
        print(json.dumps(verify(run, jobs, args.commit, args.run_id, args.run_attempt),
                         indent=2))
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            subprocess.CalledProcessError) as error:
        parser.exit(1, f"Qualification rejected: {error}\n")


if __name__ == "__main__":
    main()
