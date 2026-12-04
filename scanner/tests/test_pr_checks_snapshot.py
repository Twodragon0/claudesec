"""Offline regression tests for the GitHub PR checks snapshot CLI."""

import importlib.util
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "pr-checks-snapshot.py"
SPEC = importlib.util.spec_from_file_location("pr_checks_snapshot", SCRIPT)
SNAPSHOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SNAPSHOT)

MIXED_CHECKS = [
    {
        "name": "scanner-unit-tests",
        "state": "SKIPPED",
        "startedAt": None,
        "completedAt": None,
    },
    {
        "name": "Security Scan Gate",
        "state": "FAILURE",
        "startedAt": "2026-01-01T00:00:00Z",
        "completedAt": "2026-01-01T00:00:05Z",
    },
    {
        "name": "Lint",
        "state": "IN_PROGRESS",
        "startedAt": "2026-01-01T00:00:00Z",
        "completedAt": "0001-01-01T00:00:00Z",
    },
]


class TestPRChecksSnapshot(unittest.TestCase):
    def test_authentication_error_reports_gh_stderr(self):
        message = "To get started with GitHub CLI, please run:  gh auth login"
        result = subprocess.CompletedProcess(["gh"], 4, stdout="", stderr=message)
        with (
            mock.patch.object(SNAPSHOT.subprocess, "run", return_value=result),
            self.assertRaises(SystemExit) as error,
        ):
            SNAPSHOT.read_checks(605, "Twodragon0/claudesec")
        self.assertEqual(error.exception.code, message)

    def test_missing_gh_reports_installation_requirement(self):
        with (
            mock.patch.object(
                SNAPSHOT.subprocess, "run", side_effect=FileNotFoundError
            ),
            self.assertRaises(SystemExit) as error,
        ):
            SNAPSHOT.read_checks(605, "Twodragon0/claudesec")
        self.assertEqual(error.exception.code, "GitHub CLI (gh) is required.")

    def test_timeout_reports_error_and_bounds_the_subprocess(self):
        timeout = subprocess.TimeoutExpired(["gh"], timeout=30)
        with (
            mock.patch.object(SNAPSHOT.subprocess, "run", side_effect=timeout) as run,
            self.assertRaises(SystemExit) as error,
        ):
            SNAPSHOT.read_checks(605, "Twodragon0/claudesec")
        self.assertEqual(error.exception.code, "Timed out reading GitHub checks.")
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_empty_result_reports_no_checks(self):
        result = subprocess.CompletedProcess(["gh"], 0, stdout="[]", stderr="")
        with (
            mock.patch.object(SNAPSHOT.subprocess, "run", return_value=result),
            self.assertRaises(SystemExit) as error,
        ):
            SNAPSHOT.read_checks(605, "Twodragon0/claudesec")
        self.assertEqual(error.exception.code, "No checks reported for this PR.")

    def test_pending_exit_still_prints_mixed_check_results(self):
        result = subprocess.CompletedProcess(
            ["gh"], 8, stdout=json.dumps(MIXED_CHECKS), stderr=""
        )
        output = io.StringIO()
        with (
            mock.patch.object(SNAPSHOT.subprocess, "run", return_value=result),
            mock.patch.object(sys, "argv", [str(SCRIPT), "605"]),
            redirect_stdout(output),
        ):
            SNAPSHOT.main()

        rows = [line.rsplit(None, 2) for line in output.getvalue().splitlines()]
        self.assertEqual(
            rows,
            [
                ["Lint", "in_progress", "—"],
                ["Security Scan Gate", "fail", "5s"],
                ["scanner-unit-tests", "skipped", "—"],
            ],
        )
