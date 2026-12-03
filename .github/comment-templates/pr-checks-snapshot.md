# GitHub Checks Snapshot

GitHub checks snapshot before merge (`gh pr checks <PR_NUMBER>`):

```text
shell-lint                  <pass|fail|skipped>   <duration>
scanner-unit-tests          <pass|fail|skipped>   <duration>
dashboard-regression-check  <pass|fail|skipped>   <duration>
markdown-lint               <pass|fail|skipped>   <duration>
link-check                  <pass|fail|skipped>   <duration>
Analyze (actions)           <pass|fail|skipped>   <duration>
Analyze (python)            <pass|fail|skipped>   <duration>
CodeQL                      <pass|fail|skipped>   <duration>
GitGuardian Security Checks <pass|fail|skipped>   <duration>
```

Use this template when adding a PR checks comment so reviewers always see the same format.

For a skipped check, use `skipped` and `—` for duration. Record the job name and
its path or event condition under **Validation** in the PR body.
