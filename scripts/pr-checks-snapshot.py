#!/usr/bin/env python3
"""Print a read-only GitHub pull request checks snapshot (Python 3.11+)."""

import argparse
import json
import subprocess
from datetime import datetime

REQUIRED_CHECKS = {"Lint", "Security Scan Gate"}
STATUS_LABELS = {"SUCCESS": "pass", "FAILURE": "fail", "SKIPPED": "skipped"}


def read_checks(number: int, repo: str) -> list[dict]:
    command = [
        "gh",
        "pr",
        "checks",
        str(number),
        "--repo",
        repo,
        "--json",
        "name,state,startedAt,completedAt",
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except FileNotFoundError:
        raise SystemExit("GitHub CLI (gh) is required.") from None
    except subprocess.TimeoutExpired:
        raise SystemExit("Timed out reading GitHub checks.") from None

    # gh can return nonzero and still supply valid checks (for example, pending CI).
    try:
        checks = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise SystemExit(
            result.stderr.strip() or "Could not read GitHub checks."
        ) from None
    if not isinstance(checks, list) or not checks:
        raise SystemExit(result.stderr.strip() or "No checks reported for this PR.")
    return checks


def duration(check: dict) -> str:
    start, end = check["startedAt"], check["completedAt"]
    if check["state"] == "SKIPPED" or not start or not end:
        return "—"

    started, completed = datetime.fromisoformat(start), datetime.fromisoformat(end)
    if started.year == 1 or completed < started:
        return "—"
    return f"{(completed - started).total_seconds():.0f}s"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int, help="Pull request number")
    parser.add_argument(
        "--repo", default="Twodragon0/claudesec", help="GitHub OWNER/REPO"
    )
    args = parser.parse_args()
    if args.pr < 1:
        parser.error("PR number must be positive")

    checks = read_checks(args.pr, args.repo)
    checks.sort(
        key=lambda check: (
            check["name"] not in REQUIRED_CHECKS,
            check["name"].casefold(),
        )
    )
    width = max(len(check["name"]) for check in checks)
    for check in checks:
        state = check["state"]
        label = STATUS_LABELS.get(state, state.lower())
        print(f"{check['name']:<{width}}  {label:12}  {duration(check)}")


if __name__ == "__main__":
    main()
