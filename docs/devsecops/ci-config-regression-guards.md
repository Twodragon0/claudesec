---
title: CI Config Regression Guards
description: Catalog of ClaudeSec's pytest guards that prevent CI security/quality gates from being silently weakened or removed
tags: [ci-cd, supply-chain, devsecops, testing, branch-protection]
---

# CI Config Regression Guards

ClaudeSec's CI gates (coverage floors, action SHA pins, required-check topology,
the security-scan severity block) are the controls that stand between a
regression and a green build. They are also easy to weaken **silently** — a
lowered threshold, a job dropped from an aggregator's `needs:`, or a tag
re-introduced in a `uses:` line passes review unnoticed and disables enforcement
without any visible failure.

This is a recognised CI/CD risk class: **OWASP CICD-SEC-1 (Insufficient Flow
Control Mechanisms)** and **CICD-SEC-7 (Insecure System Configuration)**, and
the supply-chain integrity expectations of **NIST SSDF (SP 800-218) PO.3 /
PW.4**. To make any such weakening explicit and reviewable, ClaudeSec ships
small **config regression guards**: stdlib-only `pytest` tests that read the
workflow YAML and assert each invariant still holds.

## Conventions

All guards follow the same rules (see the existing files for reference):

- **Location**: `scanner/tests/test_ci_*.py`, executed by the `scanner-unit-tests`
  job (`python3 -m pytest scanner/tests/`).
- **Stdlib-only**: regex / line scanning, **no PyYAML** — it is not in
  `requirements-ci.txt`, so `import yaml` would fail in CI. (The
  `workflow-fork-guard` job installs PyYAML separately for its own script, from
  its own pinned `requirements-fork-guard.txt` — kept out of `requirements-ci.txt`
  precisely so this premise stays true.)
- **No `scanner/lib` import**: guards add tests without touching the measured
  coverage, so they never move the 99% `scanner/lib` floor.
- **Direction-explicit semantics**: floors use `>=` (ratcheting a floor *up*
  stays green; lowering/removing trips it); pins use exact/`==`; presence checks
  assert a trigger/flag still exists. State the direction in the docstring.
- **Non-vacuous**: prove the guard fires on the regression it targets (simulate
  it) before shipping. Avoid regexes that match commentary in the workflow.
- **Dual-runner**: pass under both `pytest` (CI) and `python3 -m unittest`.
- **Shared primitives**: comment-stripping, continuation-joining, and `on:`-block
  extraction live in `scanner/tests/_ci_guard_util.py` (`strip_comment_lines`,
  `non_comment_lines`, `join_continuations`, `extract_on_block`), together with the
  YAML-shape primitives added in #393 — `yaml_key_pattern` (a key is bare OR
  quoted), `explicit_key_lines` (fail closed on `? key` / `: value`), and
  `workflow_and_action_files` (workflows in BOTH extensions plus composite
  `action.yml`), the single-sourced `uses_refs` action-ref matcher, and the two
  block primitives added 2026-08-11 — `block_ends_at` (a blank or COMMENT line ends
  no mapping block) and `key_column` (derive a block's key column ignoring blank and
  comment lines) — plus `key_line` (read WHICHEVER key a line declares, bare or
  quoted, with its own column and its value; for a scanner that must react to a key
  it does not know the name of, e.g. to consume some other key's block scalar before
  it is mistaken for the one under inspection). **Never write `key\s*:` by hand** — compose `yaml_key_pattern` —
  and **never hand-roll a block terminator or a `min(indent)` derivation**: five
  copies of the latter existed and the comment case was wrong in every one. Import them as a
  top-level module after putting the test dir on `sys.path` so they resolve under
  both runners. The `_`-prefixed name keeps the module out of pytest collection
  and the `test_ci_*.py` catalog glob (no Catalog row needed). **Always strip
  comments and scope tokens** before a presence check — a token in a `#` comment
  or a second weaker assignment must not satisfy an invariant (the false-negative
  class hardened across these guards).

## Catalog

| Guard | Protects | Key assertions | Landed |
|-------|----------|----------------|--------|
| `scanner/tests/test_ci_coverage_thresholds.py` | Coverage floors in `lint.yml` | pytest `--cov-fail-under >= 99`; bash kcov `threshold >= 90.0`. Both floors are read from shell inside `run:` blocks, so the scan strips comments with the bash-aware `strip_inline_comment_sh` — a floor surviving only in a `;#`/`&#`/backtick comment is not an active gate | #200 |
| `scanner/tests/test_ci_gate_topology.py` | Enforcement topology of EVERY workflow hosting a required aggregator | every `uses:` is 40-hex SHA-pinned (OWASP A08) across all `.github/workflows/*.yml`/`*.yaml` **and** composite `.github/actions/**/action.yml` (a composite carries `steps[].uses`, and a tag pin planted there was unreachable — the directory was never globbed); every job is in `lint-gate.needs` or a tiny documented allowlist. The `uses:`, `jobs:`, `lint-gate:` and sibling-job keys are read bare OR quoted, and `? uses`/`? jobs`/`? needs` explicit-key forms fail closed — a quoted key hid an action ref from the SHA scan, and a quoted sibling job smuggled a foreign `needs:` entry into lint-gate's list. **Generalised 2026-08-10 — it had only ever read `lint.yml`.** The every-job-is-gated rule was hardcoded to that one file, so a job added to `security-scan.yml` and left out of `security-scan-gate.needs` was invisible to the entire suite (**1952 passed** with a rogue `run: exit 1` job that could never block a merge) — even though "Why two required checks matter" above states this is precisely the gap the topology guards catch. It was true for one of the two required workflows. The scope is now DERIVED from the codified `DESIRED_CONTEXTS` via the shared `required_aggregators()` — the same fix #407 applied to the disable class — so a third required workflow is covered the day it appears rather than after the next audit. `UNGATED_JOBS_ALLOWLIST` is keyed by `(workflow, job)`: a flat name set was harmless while one file was read and becomes an allowlist that silently widens the moment a second is. The hand-rolled `_lint_gate_needs` parser is gone, replaced by the shared `job_block`/`job_needs` after verifying they agree on the real `lint.yml` (15 identical entries) and on the quoted-sibling fixture that proved the hardening — that mutation test is KEPT, since the point of a replacement is that the hardening survives it. Mutation self-tests cover an ungated job in BOTH required workflows, the aggregator-resolution vacuity canary, and the file-scoping of the allowlist | #201 (allowlist tightened in #203), #393, this PR |
| `scanner/tests/test_ci_security_gate.py` | `Security Scan Gate` + DAST signals | `security-scan-gate` keeps `name`, `if: always()`, `needs: ⊇ {changes, scan, lighthouse}`, pass-set `not in (success, skipped)`; `dast-baseline.yml` keeps its `pull_request` trigger; `dast-full-scan.yml` keeps its `schedule:` trigger. **The `coverage-notice` requirement was REPLACED in #497**: the scan is no longer gated on `DAST_TARGET_URL` (it targets this repo's own dashboard container), so it cannot skip and a notice about a missing variable would report "not running" on nights the scan ran fine. The invariant is now the ABSENCE of the configuration dependency — no `vars.` gate on the job, a `target:` line keeping the localhost fallback, something actually starting the container, and the `workflow_dispatch` input NOT `required: true`. The history it replaced: the variable gate made 42 consecutive nightly runs report a clean `skipped` (six weeks of ZERO automated DAST, no red build, workflow name still promising nightly coverage). One of the four new assertions was INERT on arrival — `assertIn("http://localhost:11777")` was satisfied by the `until curl -sf` wait loop, so deleting the fallback from the target expression left it green; it is now bound to the `target:` LINE with the line count asserted so a second `target:` cannot shadow it | #205, #216, #397, #406 **The severity block is no longer guarded here — see the `test_ci_security_gate_behaviour.py` row.** Finding #1 from the 2026-08-07 audit (`conditional_body_from` searched the block ANCHOR in RAW text while comment-stripping only the body it returned, so one line `# was: if [ "$CRITS" -gt 0 ]; then exit 1; fi` anchored the scan inside itself, returned ` exit 1; ` and certified a DELETED gate while bash exited 0 on a CRITICAL) is CLOSED — by deleting the function and its six comment-evasion self-tests, not by patching them. Three successive line-scanner fixes were each defeated (1 shape, then 4, then 6: quoted string, heredoc body, multi-line YAML scalar, space-indented heredoc terminator, two heredocs on a line, split/non-word delimiters), which is ADR-001 §5's redesign signal. The invariant now lives in a check that EXECUTES the gate, and the HIGH-stays-non-blocking direction — the one thing the text version uniquely covered — moved with it as a third fixture. Keeping the text assertion as belt-and-braces was considered and rejected: a second, weaker proof of an already-behavioural invariant is not redundancy, it is a defect with a maintenance cost and a standing `KNOWN_STRIP_ORDER_EXCEPTIONS` entry (that baseline is EMPTY again). What remains in this file is the enforcement TOPOLOGY, which has no runtime to execute. |
| `scanner/tests/test_ci_required_jobs_exist.py` | Existence of security/enforcement jobs in `lint.yml` | `{gitleaks, pii-check, dependency-review, workflow-fork-guard, scanner-unit-tests, scanner-shell-coverage}` are all present — deleting a whole job is a silent control loss the topology guard cannot see. **Made non-vacuous 2026-08-10:** `REQUIRED - jobs` is empty both when every job is present and when the parser silently returns everything, and only the second half was covered (`test_parser_canary`, for one key). The check is now `missing_required_jobs()`, mutation-tested by deleting each required job's block from the REAL `lint.yml` one at a time and asserting THAT job is the one reported — a synthetic fixture would not have proven the parser matches this file's actual indentation. Also pins a job demoted to a `#` comment (the substring `gitleaks:` survives, so a raw-text presence check reads green) and two no-false-alarm directions: an added unrelated job, and a required job written with a quoted `"gitleaks":` key | #215 |
| `scanner/tests/test_ci_codeql_single_model.py` | Single CodeQL model (default setup only) | no workflow uses `github/codeql-action/init` or `/analyze` (a repo-level analysis would duplicate the default-setup model); `upload-sarif` is allowed (DAST SARIF upload, not analysis). Scans workflows in BOTH extensions plus composite `action.yml` (a `codeql.yaml` or a composite invoking `init` is just as much a second model and neither was enumerated), reads the `uses:` key and its value bare OR quoted, and fails closed on `? uses` | #215, #394 |
| `scanner/tests/test_ci_npm_publish.py` | npm release supply-chain integrity + auto-release wiring (`npm-publish.yml`) | every `npm publish` carries `--provenance` (SLSA attestation); workflow-level `permissions:` stays `contents: read` (job-level `id-token: write` + `contents: write` are not flagged) — the write-grant scan reads a quoted VALUE (`packages: "write"` returned an EMPTY grant list, so the scan reported nothing while the permission was live) and now runs BEFORE the whole-block anchor, because behind it the fixed scan could never be the reporter and its correctness was unobservable; the publish job upgrades npm (`npm install -g npm`, OIDC needs >= 11.5.1 but Node 22 ships npm 10.x); the `on:` block keeps a push-to-`main` trigger (version-bump auto-publish) and a `contents: write` exists for pushing the `vX.Y.Z` tag. **2026-08-11: the block EXTRACTOR was the bypass, not either assertion.** It ended the block at the first `^\S` line — "dedent to the next top-level key" — and a column-0 `#` comment matches that, while PyYAML discards comment lines before structure. One comment under `permissions:` hid everything below it: PyYAML resolved `{'contents': 'read', 'packages': 'write'}` on the real file while this guard reported **12 passed**. Both least-privilege assertions fell together, including the whole-block anchor described above as "a structural catch-all for any added key the write-grant scan does not classify" — it is a catch-all only over what the extractor RETURNS, and the truncated block really was exactly `contents: read`. Now uses the shared `block_ends_at`, with a mutation test on the real file and a no-widening direction (a job-level `id-token: write` must stay outside the scan) | #216, #262, this PR |
| `scanner/tests/test_ci_cross_os_non_required.py` | Cross-OS live-runner workflow stays non-required | `cross-os-checks.yml` exists and keeps `workflow_dispatch` (standalone informational lane); `lint.yml` references none of `{cross-os, live-os-checks, macos-latest, windows-latest}` — so the costly/flaky macOS+Windows runs never become a required merge gate. The `runs-on:`/matrix `os:` key is read bare OR quoted (`"runs-on": macos-14` selected the same runner past the bare-only regex), the job-name collision check accepts a quoted key AND a quoted value (`"name": "Lint"` masqueraded as the required context), and `? name`/`? runs-on` fail closed | #228, #394 |
| `scanner/tests/test_ci_needs_output_refs.py` | Every `needs.<job>.outputs.<name>` expression in a workflow RESOLVES, and every `github.<prop>` in an `if:` is a real context property | GitHub does not fail an expression naming something nonexistent — it yields `''`, so `if: needs.changes.outputs.pythonn == 'true'` is permanently false, the job is permanently `skipped`, and `lint-gate` counts `skipped` as a pass. A one-character edit silently deletes a gate and the check reads GREEN forever. Three ways the same expression goes empty are checked: the output is not in the producing job's `outputs:` map; the job is not a top-level job; the referencing job does not list the producer in its own `needs:`. `outputs:` names are column-derived at BOTH levels (`key_column` twice), so a step-level `with: outputs:` cannot supply names and a dedented `steps:` list cannot walk them out from under a fixed anchor; job keys are read bare or quoted (#391/#393 class). The `github.<prop>` half is scoped to `if:` VALUES — elsewhere `github.` collides with `github.com`/`github.io` URLs and `github.rest.*` inside `actions/github-script` (Octokit, not the Actions context) — and validates against the documented property set, so a property GitHub adds later is REPORTED rather than silently accepted. Deliberate false negatives: `steps.<id>.outputs.*` (written at runtime, no static declaration) and `github.event.*` (no fixed schema); a job-level `uses:` reusable-workflow call would be a false alarm (zero exist today). Verified against the REAL `lint.yml`: 5/5 mutations reported (output typo on a new and a pre-existing job, job-name typo, dropped `needs:` edge, `github.event_nam`), and the same typo planted in a COMMENT correctly stays silent. **Earned by #396/#397 from the other direction:** `lint.yml` has no `schedule:` trigger, so the `\|\| github.event_name == 'schedule'` arm was DEAD in seven jobs — `npm-audit` ran on nothing for ~7 weeks / 117 commits and `dast-full-scan`'s nightly was silently `skipped` ~42 nights. Nothing pinned the expressions themselves: measured 2026-08-24, mutating `outputs.shell` -> `outputs.shel` and `github.event_name` -> `github.event_nam` each left all 918 pre-existing guards GREEN. | this PR |
| `scanner/tests/test_ci_scanned_provider_invariant.py` | An unread artifact may never be presented as evidence — Prowler OCSF providers (both loader copies) AND nmap/sslscan network artifacts (`scanner/lib/dashboard_data_loader.py`) | `load_prowler_files`' keys are passed verbatim as `map_compliance(..., scanned_providers=...)`, so a provider present with an EMPTY finding list asserts "Prowler assessed this and found nothing" — the strongest claim the dashboard makes. Returning `[]` for a file that never decoded laundered an unread file into a clean bill of health. **Measured before the fix:** one `0x80` byte spliced into a 3-finding `prowler-aws.ocsf.json` (realistic — any non-UTF-8 byte in a cloud resource tag/owner/description) turned three real `iam_user_mfa_enabled` FAILs into `NIST AC-2 PASS` carrying `match_source="prowler"`; a MISSING file already degraded provenance to `keyword`, so the corrupt file was the WORSE of the two and nothing on screen distinguished them. The #454/#455/#459 false-PASS class reached through the LOADER, which those PRs never touched; `prowler_compliance_summary.py` has had it right all along by adding the provider only after the parse succeeds. **This guard EXECUTES rather than greps** (ADR-001 §5, #404): a source pin on `errors="replace"` or on `if items is None: continue` survives any refactor that keeps the tokens and loses the behaviour, so it drives the real loader and the real `map_compliance`, with the native mapping supplied hermetically via `CLAUDESEC_PROWLER_COMPLIANCE_DIR` (no Prowler install, no network) — and a positive control asserts that fixture actually loaded, because with Prowler absent the whole native/#455 branch silently does not execute and a pre-fix run shows ZERO changed verdicts, which reads as "no bug". Both directions pinned: an unread provider must be absent AND announced (a silent drop trades a false PASS for the invisible gap of #445/#446/#448), while a legitimately empty `[]` must stay claimed or closing this would stop reporting every clean provider. Recovery is asserted as exact, 50 of 50 findings. Documented residual: when one of several files for a provider fails and a sibling succeeds the provider stays claimed, since dropping it would hide genuine findings — pinned by its own test so the trade-off stays a decision. Non-vacuity per ADR-001 §4: two self-tests restore the pre-fix loader and confirm it still reproduces the defect. It imports `scanner/lib` deliberately, as `test_ci_provider_labels_sync.py` and `test_ci_diagram_gen_canonical_sync.py` already do. **Second data path — `diagram_data`**: an independent second copy of the loader that violated the same invariant for as long as the first did (#471 fixed only `dashboard_data_loader`, so the guard covered one of two doors); pinned with its own non-vacuity shim plus a header paragraph forbidding a third copy without a class here. **Third data path — network artifacts**: `load_network_tool_results` appended `{"hosts": []}` for an unparseable nmap file and `{"data": {}}` for an unreadable sslscan file, which drew an "Nmap scan summary" card indistinguishable from a scan that found no open ports, an "SSL/TLS scan" card labelled "(JSON data available)" for a file whose JSON did not parse, and — worst — made `network_evidence` truthy in `build_priority_queue_html`, SUPPRESSING the "network or Datadog telemetry missing" entry from `visibility_gaps`. A corrupt artifact hid the warning that there was no network evidence. Measured: two truncated files gave `nmap_count=1 ssl_count=1 -> network_evidence=True`, `visibility_gaps=[]`, 0 warnings. Asserted by EXECUTING the real overview builder, both directions (unread must not suppress; real evidence must still suppress, or the gap is reported forever), with a non-vacuity test that drives the builder on an empty payload — the first draft grepped the gap string out of the source and `test_ci_guard_assertion_scoping` correctly rejected it as inert, since commenting the control out leaves the token in the file. | this PR |
| `scanner/tests/test_ci_net005_fail_escalation.py` | NET-005 SSH-open-to-world FAIL escalation (`network/tls.sh`) | NET-005 keeps `fail "NET-005" ... "critical"` and an ERE `(0\.0\.0\.0/0.*22\|port.*22.*0\.0\.0\.0/0)` alternation; no `\|` literal-pipe regression (which silently downgraded it to WARN, fixed in #224) | #228 |
| `scanner/tests/test_ci_dependabot_automerge.py` | Dependabot auto-arm safety (`dependabot-auto-merge.yml`, a `pull_request_target` write-token workflow) | keeps the fork guard (`actor==dependabot[bot]` AND `head.repo.full_name==github.repository`), the hard-exclude path arms (`Dockerfile*`/`.github`/`scanner`/`hooks`/`scripts`), the `semver-patch\|minor`-only update-type allowlist + `semver-major` exclude, the `pip\|docker\|github-actions` ecosystem allowlist, and `gh pr merge --auto`; forbids `--admin` (a wholesale branch-protection bypass — still forbidden now that code-owner review is off, since `enforce_admins` and the two required contexts remain the real gate) and the `pr review --approve` bot self-approve removed in #249 (OWASP CICD-SEC-1/-4). Every check — the aggregate validator AND the narrower per-invariant tests — runs against the bash-comment-stripped text (`strip_inline_comment_sh`), so an arm parked behind `;#` neither satisfies a REQUIRED token nor false-trips a FORBIDDEN one | #249, #250 |
| `scanner/tests/test_ci_codeowners_invariants.py` | `.github/CODEOWNERS` keeps security-sensitive paths code-owner gated | every required pattern (`*`, `.github/workflows/`, `.github/CODEOWNERS`, `hooks/`, `scanner/`, `scripts/`, `templates/`, `Dockerfile*`, `docker-compose*.yml`) is present AND has a non-empty `@owner`; the global `*` default must have an owner — else those paths merge with NO code-owner review (CODEOWNERS now drives reviewer AUTO-REQUEST only — `require_code_owner_reviews` is false, so an owner-less pattern means nobody is notified rather than nobody can merge) | #248 |
| `scanner/tests/test_ci_no_ere_pipe_regression.py` | No literal `\|` in an ERE context in `scanner/checks/**` + `scanner/lib/**` `.sh` | flags `\|` (literal-pipe, NOT alternation) inside `grep -[qnrlc]*E`, the `_code_grep`/`files_contain`/`file_contains` helpers, and bash `[[ =~ ]]` — the silent detection-breaking bug class fixed in #221/#223/#224; two intentional literals (`code/injection.sh` `\|safe`, `solutions.sh` `curl\|sh`) are allowlisted and asserted still present | #244, #246 |
| `scanner/tests/test_ci_prowler_provider_guard_ordering.py` | `_prowler_provider_available` precedes `_prowler_report` per provider (`scanner/checks/prowler/integration.sh`) | within each provider section of the Provider Scans block, `min(guard line) < min(report line)` — reordering would silently regress the #238 build-parity fix (lean image would emit a misleading auth warning instead of an accurate "not in this build" skip); promotes the shell-level `#241` assertion into the pytest CI gate. `integration.sh` is pure bash, so guard/report call detection strips trailing comments with `strip_inline_comment_sh`: a decoy `echo x;#_prowler_provider_available "…"` must not lend its early line number to `min(guard)` and mask a real guard that now sits after the report | #242 |
| `scanner/tests/test_ci_catalog_completeness.py` | Completeness of this catalog vs the on-disk guard suite | every `scanner/tests/test_ci_*.py` file has its repo-relative path listed in this catalog (presence) — a new guard added without a Catalog row is silent documentation drift that makes the inventory understate coverage; the meta-guard documents itself so the invariant is uniform. **Compares against `docs/devsecops/ci-guard-inventory.toml`, not this document, as of the PR below.** Reading the prose put the entire Markdown scan-evasion class between this guard and its invariant; #528 and #529 patched the reduction twice and the second still left a MEASURED 14 silent-pass shapes, because the divergence is two-layer (markdown -> HTML -> browser) and a stdlib regex cannot model it. ADR-001 §5 says to invert rather than patch an enumeration a third time, so the comparison is now a set difference over parsed TOML with **no Markdown anywhere in this guard's path**. The published table is still checked, deliberately more weakly, by `test_ci_catalog_doc_sync.py`. Mutation self-tests | #254; reduction widened in this PR |
| `scanner/tests/test_ci_catalog_no_ghost_rows.py` | No ghost rows in this catalog vs the on-disk guard suite | every concrete `scanner/tests/test_ci_<name>.py` path cited in this catalog resolves to a real file (existence) — the reverse of the completeness guard: a renamed/deleted guard left in the table is a ghost row that makes the inventory overstate coverage. Together the two guards verify a 1:1 catalog↔suite mapping. **Compares against `ci-guard-inventory.toml` as of the PR below**, same inversion as the completeness guard above and for the same reason: an inventory holds names, so there is no reduction, no residual, and no prose-glob special case to skip. The direction argument that used to justify stripping (a hidden row claims no coverage, so flagging it would be a false alarm) is moot — a TOML entry is either there or not. Mutation self-tests | #255 |
| `scanner/tests/test_ci_catalog_doc_sync.py` | The PUBLISHED catalog against the machine-readable inventory — the ONLY remaining reader of the prose | set EQUALITY in both directions between the guard paths and collector modules this document shows a reader and the lists in `ci-guard-inventory.toml`: the doc may neither omit an inventory entry nor present one the inventory lacks. Created when three guards moved off prose (ADR-001 §5's invert-don't-patch, after the reduction's residual was measured at 14 silent-pass shapes). **It still carries that residual, and that is the design:** what changed is the failure mode. Before, a hidden row meant a guard certifying coverage the published inventory does not show — silent, and about the guard suite. Now it means the doc and the TOML disagree — documentation drift, reported here, with the guard suite's own inventory untouched. Degrading the inventory for real now requires editing the TOML too, which fails `test_ci_catalog_completeness`'s on-disk comparison outright. **Holds NINE self-tests genuinely moved from the three converted guards, one WIDENED, plus five new** — each labelled `moved`, `WIDENED` or `NEW in this PR`. An earlier draft of this row and of the guard's docstring claimed all fourteen were "deleted from the three converted guards"; an AST diff of test-method names between the base commit and this one showed ZERO tests were deleted from `test_ci_markdown_scan_evasion`, and the fence, HTML-block and fenced-`#`-comment cases never had a test in the two guards they were attributed to — those vectors were fixed in the shared reduction and pinned in the vector matrix, never per-consumer. The labels are the whole mechanism by which a later auditor answers "did coverage survive the refactor?", so a wrong one is worse than none. Two named canaries are gone rather than moved and the guard says where their property lives. **Row matching is scoped to the FIRST CELL of a pipe-delimited row inside the `## Catalog` section**, after a review defeated a whole-document scan four ways with no Markdown trickery at all: deleting a row and adding one prose sentence naming the path; moving the row to a `## Retired` section as a one-liner with no pipes; a row in another section; and one guard listed TWICE with contradictory verdicts hidden by a de-duplicating set. All four are now pinned, `documented_rows` returns a LIST so duplication stays visible, and a gutted row — right first cell, every other cell emptied — is an ACCEPTED LIMIT asserted as such. **`TestTheDocAgreesWithTheRenderer` adjudicates against `markdown-it-py` rather than against the reduction**, which is the only way to catch the RESIDUAL here — every set comparison computed from the reduction agrees with itself, and a review proved the consequence: four inserted lines left a reader seeing ZERO of 70 guard rows with 68 guard tests green. That class used to skip without markdown-it and so did not fire on a catalog-only PR; **CLOSED by the `renderer-canary` job (#531)**, which installs the oracle and fails rather than skips without it. This sentence read "logged as a KNOWN GAP in the backlog above" for one commit after the backlog entry itself had been marked closed — a row pointing at a resolved entry as if it were open, which is the #411 drift shape exactly, found by re-reading the row rather than by any check. Nothing mechanizes "this verdict is still true", so the row carries the closure inline instead of delegating it | this PR; gap closed #531 |
| `scanner/tests/test_ci_adr_decision_numbering.py` | EVERY ADR's Decision NUMBERS, because citations carry only the number (ADR-001 alone reached 81 cited places, 64 as `ADR-001 §N`, which is all this guard can match) | pins `number -> title` for every decision in every ADR (prefix match, so rewording a body stays green). Inserting a decision anywhere but the end, renumbering, reordering, deleting or RETITLING one fails the build; a citation to a number that does not exist (`§10`) fails too. Appending costs one line in `DECISIONS_BY_ADR` — deliberately a review moment rather than a silent re-pointing of sixty citations. **The ADR series is DISCOVERED** from `docs/devsecops/adr-[0-9]*.md` and an ADR on disk with no pinned block FAILS, so a new ADR cannot start collecting citations outside the scan (#501's derived-list lesson, one level up from the pin). Deriving the list was not sufficient on its own: the first draft filtered the glob through an id regex requiring a slug after the number, so `adr-005.md` matched the glob, failed the regex and was dropped in SILENCE — unpinned and unscanned at 90 green tests, because `test_every_adr_is_pinned` compares the pinned set against the already-filtered result and a dropped file is absent from both sides. Found by review, not by the suite. The glob and the id regex are now pinned against each other by COUNT, which also catches two files keying to one id — previously a silent last-writer-wins over an unsorted `glob()`, so the verdict differed between a dev machine and CI depending on `scandir` order. A separate check pins the id to the three-digit form `adr-index.md` documents, because `_CITE_RE` can only see that shape: an `adr-0004-*.md` was discoverable but permanently UNCITABLE (pinned under `0004`, while a three-digit citation dangles forever and a four-digit one is invisible), three id spellings in one system that no test connected. The Decision section is read through THREE shared strippers before any matcher runs — closed HTML comments, code fences, then HTML blocks — followed by truncation at an unclosed comment opener, and that whole chain exists because each layer was a measured SILENT PASS: a decision "retired" into an HTML comment, into a fence, into a `<div>` with no blank line, or behind an unterminated comment opener stayed in the parsed list while vanishing from the rendered document. (Written without the literal tokens: this catalog is itself scanned through `strip_html_comments`, and the first draft of this very sentence left an unbalanced opener that paired with a closer 486 lines below and swallowed 51 guard rows — `test_ci_catalog_completeness` reported them all missing. Prose about unclosed openers, deleted by an unclosed opener.) Raw-text scanning here UNDER-reports, the opposite of the spelling guard below, which reads raw precisely because over-reporting is all it can do. The ORDER is adjudicated against `markdown-it-py` in `commonmark` mode rather than argued — two orderings were each defensible in prose and each wrong on one case — and all TWELVE cases are pinned against the renderer itself (eleven until the last named over-strip was repaired and moved into the agreement list; a review caught this row still saying eleven while also calling the moved case the twelfth, contradicting itself), and the one remaining disagreement — a comment opening inside a fence and closing outside it — was pinned as a NAMED over-strip whose test would go RED if it were ever repaired. It was repaired: giving `strip_html_comments` the inline-code-span masking its sibling already had made the parse agree, so the case moved into the agreement list and the limits test was DELETED rather than left iterating an empty dict. There are now no known disagreements with the renderer. Two decision FORMS are read — ADR-001's numbered list and ADR-002's `### §N — Title` headings — and a section that parses under BOTH yields nothing rather than silently picking one, because a list read through the wrong matcher is a pin over the wrong strings. A citation resolves against the ADR it NAMES, so a number that exists in one ADR is still dangling when cited against another. **This is a fixed drift, not a hypothetical:** on 2026-08-11 a sweep found 26 `ADR-001 §4` citations of which **23 meant §5** ("Prefer a grammar-complete rule"), quoting its text verbatim — "prefer a rule complete by construction over an incomplete reassembler", "a third patch to an enumeration is a redesign signal", "model the grammar, not a proxy". §4 is the mutation-self-test decision and exactly TWO citations meant it, so every one was classified by its quoted text before being touched — a blanket rewrite would have broken those two. The ADR was NOT renumbered back to suit them: that would have broken §1/§2/§3/§6's citations instead, which is the trap this guard exists to close. Two vacuity canaries (the Decision section must parse — **per ADR**, since a repo-wide check would let a renamed heading in one ride on another's items; and the citation scan must still find >= 40 references) and parser mutation tests for both forms, including that a nested sub-item must not be collected as decision 1, that a `##`-level decision heading does not join the list, and that an ambiguous section refuses to parse. Generalised to the series in the PR below, measured by reverting each widening in memory: eight one-line reversions, each caught | this PR; generalised to `ADR-\d{3}` on 2026-09-04 |
| `scanner/tests/test_ci_actionlint_gate.py` | That `actionlint` is a CI GATE rather than a manual pre-PR habit — a job EXECUTES it, `shellcheck` is INSTALLED at a pinned version equal to `shell-lint`'s and asserted BEFORE it, both binaries are pinned by version AND verified by sha256 per artifact, and a SECOND pass runs SC2154 | Measured when this guard landed: `actionlint` exited **1** on `main`, on an SC2129 in `prowler-python-watch.yml` that had sat there for weeks while every PR body recorded `actionlint … rc=0` — the claim rested on whoever opened the PR having run it, and `grep -rn actionlint \.github/workflows/*.yml` returned nothing. It became load-bearing when the round-2 review of #468 could not settle whether the exotic YAML key shapes it found were loadable by Actions at all: the closest oracle was a tool CI did not run. The SHELLCHECK ASSERTION is the subtle third: actionlint runs its shellcheck-backed rules only when `shellcheck` is on PATH and SILENTLY SKIPS them otherwise, exiting 0 either way, so a runner-image change that dropped it would halve the gate with no signal — the same premise-wrong-reads-as-working shape as the dead kcov detection in #466. A FOURTH job rather than a step in `ci-guards`, for the reason written out on `renderer-canary`: that job's admissibility on the broad `ci_config` bucket rests on installing NOTHING. Same bucket though, because `ci_config` is the one matching `.github/**` — gated on `shell` it would skip on a workflow-only PR, the path-gating-hides-drift class that left pip-audit (#392) and npm-audit (#394) reading green while running never. Mutation self-tests: invocation deleted, commented out, and narrowed to a path; shellcheck assertion deleted with the `$(shellcheck --version)` echo LEFT BEHIND (a command substitution is not an assertion — admitting `(` to the command-position class made that echo satisfy the check); sha declared but never verified; version floated to `latest`; job dropped from `lint-gate.needs`; job renamed failing closed; the SC2154 second pass deleted; and `SHELLCHECK_OPTS` hoisted to `env:` — that last one changes NO shell line, and since `--include` is exclusive it would reduce the default pass to SC2154 alone, so a check reading only executed shell cannot see it. **The SC2154 pass exists because its absence already cost a broken workflow:** #539 deleted a `result_code=` capture whose only reader was further down the same `run:` body, `set -u` aborted the step on the ORDINARY path, plain `shellcheck` reported SC2154 — and actionlint, which suppresses that code by default, exited 0. No PR check runs a scheduled workflow's body, so nothing saw it until the body was executed by hand against a stub. Measured: the second pass exits 1 on that tree and 0 across every workflow here, because actionlint teaches shellcheck the step's `env:` keys. **The shellcheck VERSION is pinned and compared against `shell-lint`'s**, one spec in two files: measured on this job's first run, `ubuntu-latest` shipped 0.9.0 while `shell-lint` pinned v0.11.0, so a rule added in 0.10/0.11 was enforced on `.sh` files and silently absent from workflow `run:` bodies. The sha check is PER ARTIFACT for a reason found while writing it: with two downloads in one step, a bare `sha256sum -c` test let one verification stand in for the other's absence. One more gotcha, hit twice in two commits and now caught by the gate itself — a comment line inside a `run:` body whose first word is the linter's own name is parsed as a directive, and an unparseable one is SC1072/SC1073 . **A ninth pass then defeated the pins this guard had just added, six ways, and one was fail-OPEN:** all four `env:` pins were unanchored `re.search` over the RAW block, so each was satisfied by a `# NAME: value` comment — and `SHELLCHECK_VERSION: 0.9.0` live with `# … 0.11.0` above it made the parity check read the COMMENT and report agreement while the job installed and asserted 0.9.0, restoring the exact asymmetry the pin exists to close. The version assertion was a bare `re.search`, so a trailing `\|\| true` neutered it with every token still in place; on its own that is fail-closed (the pinned binary is still first on PATH) but with an `export PATH` that APPENDS it is not. And the `SHELLCHECK_OPTS` scan was per-JOB, so a WORKFLOW-level `env:` — which reaches every job — was invisible. Fixed by line-anchoring every pin, matching the assertion as a whole line, and scanning the workflow preamble too. `_ACTION_SHELLCHECK_VER_RE` was the ONLY regex already anchored at line start, and the only one that survived the sweep, which is the whole lesson | this PR |
| `scanner/tests/test_ci_action_pin_labels.py` | INTERNAL CONSISTENCY of the version LABEL on a SHA-pinned `uses:` ref, across `.github/workflows/`, `.github/actions/` AND `templates/` | One `(action, sha)` carries at most one label (A); one `(action, label)` maps to at most one sha (B); an action labelled at ANY site is labelled at EVERY site (C); the SET of actions carrying no label is pinned EXACTLY (`UNLABELLED_ACTIONS`, 3 measured 2026-09-18) because labels going dark disarms A/B/C without failing them — a COUNT was tried twice and is payable by unrelated additions (`>20` against 74 live; then `>=74`, which a four-step workflow funded stripping all four `setup-node` labels back under, green). Found live 2026-09-17: `lint.yml` pinned `actions/setup-python@5fda3b95…  # v6.1.0` while that SHA is **v7.0.0** — the SHA is what runs, so the cost is a reader or next bumper reasoning one MAJOR below reality; the incident #552 quotes as its deliberately-wrong example, found in a live workflow. **Two HIGHs from the mandated adversarial pass, both fixed here:** (1) the label rule was `fullmatch`, so this repo's own shipping style `# v5.0.0 (node24)` read as UNLABELLED and adopting it across an action's sites disarmed A entirely — a PoC drifted one of seven `setup-python` sites a MAJOR out and stayed green; the rule is now head-of-body with trailing context allowed (Renovate's `# tag=v1.2.3` too), while prose still donates nothing. (2) `templates/` — which `scripts/setup.sh` INSTALLS INTO OTHER REPOS, the highest-cost place for a wrong label — was outside the corpus and contained a live C violation. **What it CANNOT do, so its green is not over-read:** checking a label against the REAL tag needs the GitHub API, and guards are offline and stdlib-only — that belongs in a scheduled watch workflow (`protection-drift-watch` pattern) and is NOT built; prototyped at 19 pins/19 repos, and it needs a `v`-prefix fallback or it false-alarms forever on `treosh/lighthouse-ci-action`, which tags `12.6.2` not `v12.6.2`. Re-measured against `origin/main` pre-fix: the detector reports both mixed-label actions. Mutation self-tests plant each of A, B, C and the annotated-style disarm, assert a DELTA against the clean control rather than an empty list (#553), drive the real `label_problems` rather than a surrogate (#536), and pin both false-alarm directions (commented-out refs, prose comments, a legal consistent annotated style). Subpaths share one identity so a `codeql-action/init` vs `/analyze` disagreement is reported — the #478/#483/#511/#549 four-site shape | this PR |
| `scanner/tests/test_ci_adr_citation_spelling.py` | The SPELLING of new decision citations for ANY ADR, so the numbering guard above can actually see the population it is asserted over | four classes, each a slug: `mis-anchored` (the anchor is not exactly `ADR-NNN` plus a single space plus a DIGIT after the section mark — precisely what `_CITE_RE` requires), `adr-decision` (the word form instead of the mark), `anchored-chain` (a canonical head with a `/`-chained tail — head visible to `_CITE_RE`, tail not), and `bare-decision` (`Decision <N>` outside the ADR). Set EQUALITY against `GRANDFATHERED`: a new non-canonical citation fails, and a stale entry fails once its site is canonicalized. **Incident:** the 2026-08-12 vintage sweep (#434) found the population is 81, written five ways, of which `_CITE_RE` matches 64 — and **all five** citations still carrying a pre-renumbering number were in the invisible 17, which is why they survived #423 and #426/#430. One was an *invisible token on a visible line*: `ADR-001 §1` followed by a chained tail, match #8 of 69, read and "triaged" by every sweep. **`mis-anchored` is a RULE, not an enumeration (ADR-001 §5), and it took two rounds to become one.** Written as #434's single `ADR §<N>` spelling it left four forms invisible to *both* matchers (a U+2011 hyphen, a missing hyphen, a backticked prefix, and wrong case — the #379 lesson); generalized, it found a **live, never-censused** citation in `test_ci_strip_before_match.py` where a line wrap split `ADR-001` from its `§<N>` (canonical spelling, invisible by layout; reflowed here, so the population is 82). Then the independent ADR-001 §3 pass found the generalization's own exemption **one character short of the thing it exempts**: `_CITE_RE` needs `ADR-001 §\d+`, the lookahead required only `ADR-001 §`, so the whole family `ADR-001 §<non-digit>...<digit>` was invisible to both — including `§§<N>`, the ordinary plural-sections form. Fixed to `(?!ADR-001 §\d)` plus `§\W{0,3}` before the number. **Why the guard's own measurement could not find it:** "same five live hits, no new false positives" can only measure spellings that already exist, which is #434's finding restated against this guard. The live hit set is therefore reported before and after every widening (all four: zero added, zero removed) *and* each bypass shape is pinned as its own test. Boundaries pinned too: a mere ADR mention followed later by a section mark must NOT match, a `/ §<N>` on the next line is not a chain tail, and a date after a citation is not a chain tail. Baseline keys are `<path>\|<slug>\|<number(s)>\|#<ordinal>` — no line number (reflow-immune), the NUMBER inside the key (so it cannot degrade into a per-file count that hides a retarget), an ordinal (so a duplicate is a second entry), and the slug rather than the matched text (so this guard's own source instantiates nothing it forbids and needs no self-exemption — its fixtures are ASSEMBLED, and that test caught 28 literal fixtures in the first draft, then 6 more, then 6 again after the rule widened). ONE exemption, pinned in both directions, over a GLOB rather than a hardcoded path: any `docs/devsecops/adr-[0-9]*.md` may use bare `Decision <N>` for its own cross-references, because those are definition sites and the numbering guard reads the list directly. The glob matters — `adr-index.md` documents `adr-NNN` as a sequential series, so a hardcoded single path would have failed the first `adr-002` on its own prose; the index itself stays scanned, since it cites rather than defines. Not blanket-exempt either: a new mis-anchored reference in the ADR's drift tables still fails. Globs are IMPORTED from the numbering guard, so the two cannot drift apart on scope; measured 2026-08-12, zero forbidden spellings in the 255 tracked files outside them. **The ADR IDS are imported too**, from the numbering guard's pinned set — known ids rather than `\d+`, because a bare `\d+` would read a year as an id. **Only ONE of the four classes is gated on the pinned ids**, and getting that split wrong cost a REGRESSION that review caught and the suite did not. The rule: a class mirroring what `_CITE_RE` can SEE uses `_CITE_RE`'s own three-digit anchor shape (`anchored-chain`, `adr-decision`, and `bare-decision`'s exemption); only `mis-anchored` uses the known ids, being the one class with no other signal to tell an ADR reference from prose containing a year. The first draft gated `adr-decision` on known ids while `bare-decision` exempted any three-digit id, making the exemption WIDER than the coverage: an uppercase word-form citation of an id not pinned yet — the ordinary way to cite an ADR you are about to add — was claimed by neither class and invisible to `_CITE_RE`, where `378d09d`'s narrower exemption had caught it as `bare-decision`. The SAFETY direction — nothing escapes both classes — is now pinned, and `bare-decision`'s lookbehind carries a NESTED `(?<![-\w])` so a word-glued anchor cannot fall between the two boundaries either. It is a complement in that direction ONLY: Python's lookbehind must be fixed-width and so cannot invert the variable-width id matcher, which leaves seven shapes firing BOTH classes (lower case, no hyphen, dot separator, double space, tab, four- and five-digit ids). A draft of this row called the pair an exact complement; review measured that false. Those are false alarms on a line forbidden either way, pinned as an explicit set plus a boundary test rather than left to grow. The residual limit is pinned as a MATRIX rather than a sentence, the first draft of that sentence having been measured wrong in both directions: for an unpinned id, canonical -> silent here, dangling there; chain -> `anchored-chain` here AND dangling there; word form -> `adr-decision` here; lower case and missing hyphen -> seen by NEITHER, and reaching those two needs BOTH an unpinned id and a non-canonical spelling. The baseline KEY still carries no ADR id and cannot — `mis-anchored`'s defect often IS the missing id — so two grandfathered citations differing only in which ADR they name would share a key; stated rather than discovered, no live instance (all twelve baseline entries are ADR-001). 41 detector self-tests on synthetic text (`TestSpellingDetector`, counted from the loader at each commit — 25 at `6c9a387`, 39 at `dc3a959`, 41 here; the first draft of this row said 19, which was wrong at every commit, in a PR about a miscounted population) plus four real-file degradations of a live citation via `assert_disables`, with the encouraged forms (plain canonical, and a pair with the prefix REPEATED) as negative controls. Every review fix is proven non-vacuous by reverting JUST that fix in memory and watching its own assertion go RED — nine cases, including one that caught the `[ \t]`-not-`\s` pin as VACUOUS on the first try (its fixture's prose blocked the hop before the newline mattered). Two limits are pinned as NAMED tests rather than left as unremarked greens: the un-repeated pair, and a PAIRWISE swap of two grandfathered numbers in one file — set membership catches a one-way retarget but not a permutation (a per-file count would hide both, which is why the key is still the better choice). `bare-decision` is deliberately the narrowest class and the widening offered in review was measured and REJECTED — with the blame located: counted as NEW hits over the shipped pattern, a `\W{0,3}` joint costs **+4 on `b382641`** and **+11 on `dc3a959`** (with or without a `\d{1,2}` bound), while the bound ALONE costs **0** at both. The joint is the whole cost; the bound is free but pointless without it. Every one of those hits is this very file writing `**Decision (2026-08-12): no guard.**`, which the widened joint reads as decision 20. (An earlier draft said "six", which reproduces at no committed state — it was measured mid-edit. Hence the commits.) | this PR |
| `scanner/tests/test_ci_markdown_scan_evasion.py` | FOUR ENUMERATED Markdown evasions across every guard that reads a published document — **not the class**, and the difference is measured, not hedged | a guard whose subject is a rendered Markdown document must read it the way a reader sees it. Four constructs make raw and rendered text disagree — a closed HTML comment, a fenced code block, an HTML block (a known tag with no blank line after it), and an unterminated comment opener, which CommonMark runs to END OF DOCUMENT — and each lets a row leave the published inventory while a raw substring scan still finds it. #528 closed all four for ADR decisions but INLINE in that one guard, while five others scanned the same kind of document with less: two stripped only closed comments, and `test_ci_collector_table_completeness`, `test_ci_compliance_doc_table` and `test_ci_kisa_control_alignment` stripped NOTHING, so even a plainly commented-out row parsed as live. All twenty guard-by-vector cells were MEASURED green-while-defeated before any fix, and the four vectors were adjudicated against `markdown-it-py` 4.0.0 rather than argued. The chain now lives once, as `_ci_guard_util.rendered_markdown()`, and the ADR guard was rerouted through it — five copies of a four-call chain is the shape that lets a fix land in one and read as done (the OCSF-loader lesson). Two things are pinned independently: the vectors run against the REAL detectors (`missing_rows`, `cited_paths`, `table_files`, `parse_doc_rows`, `guide_titles`), never a surrogate, each with a control case that must SEE its payload — two detectors reported a clean 'blind' on the first probe because the payload lacked the section heading and column count they anchor on; and a CENSUS derived by AST over `git ls-files` requires every tracked `test_ci_*.py` that names a `.md` literal and performs a read to either use the reduction or declare `MARKDOWN_SCAN_EXEMPT` with a reason. The census signal is deliberately BROAD: a narrower version tracing the literal through assignments to the name passed to `read_text` looked precise and MISSED both ADR guards, whose path arrives via a glob and a comprehension variable. The exemption is a module CONSTANT read back with `ast`, so the token in a docstring or a comment line exempts nothing, and it must carry a real reason. Six exemptions today, all justified: five scan workflow YAML or `package.json` where the `.md` literal is a path, a `--body-file` argument or a `files[]` entry, and `test_ci_adr_citation_spelling` reads raw ON PURPOSE to mirror `_CITE_RE`, the consumer it protects. **An adversarial review then found four of this guard's own mechanisms green-while-defeated, all now closed and each re-attacked to confirm it.** (1) CRITICAL and armed on the published file: `strip_html_comments` did not mask inline code spans, though its sibling always had. Line 579 of this catalog spells the opener in backticks as ordinary prose; ONE `-->` added anywhere below paired with it and deleted 52,504 characters / 641 lines — the collector enumeration went 17 rows to 0 — which is both a hidden ghost row and a spurious failure of the required `Lint` check on a legitimate docs edit. (2) `test_order_is_not_commutative` pinned NOTHING: written with a backtick fence, `_CODE_SPAN_RE` (lazy, DOTALL) swallowed both fence markers as one code span, so all 24 permutations of the four primitives passed; a tilde fence takes it to 12 rejected, including the three that truncate before fences, and the 12 that remain differ from the shipped order only in trailing whitespace over the three real docs plus five adversarial ones. (3) The census checked for the pipeline with a SUBSTRING, so the token in a `#` comment or a docstring waved a raw-scanning guard through — the presence-vs-attribution shape again, in the same file whose `exemption()` is AST-based to prevent exactly it; now `applies_reduction()`, an AST call check. (4) Every probe wrapped the payload and never the ANCHOR, so moving `rendered_markdown` from before the search to after it — keeping the call, the import and the docstring — passed all twenty cells while genuinely defeated; an above-anchor vector now catches it. Fixing (1) also repaired the ADR guard's LAST named over-strip, whose test correctly went red saying "now AGREES — move it above". Non-vacuity measured by reverting each of the five reductions in turn, by adding an uncovered probe guard, and by re-running all four review attacks after the fixes — the junk-exemption attack still passes and is documented as inherent rather than papered over, since no automated check reads prose. **A SECOND independent review then rejected the commit for OVERCLAIMING, and reproducing it confirmed the rejection.** `rendered_markdown` was advertised as computing what a reader sees; it does not, because `_CODE_SPAN_RE` is a lazy DOTALL regex and a CommonMark code span is an INLINE construct confined to one block, so it crosses blank lines, headings and HTML blocks. Differential fuzz against `markdown-it-py` 4.0.0 over 16,831 random 3-7 line documents found **45 shapes** the reduction keeps and a browser does not show. One was a genuine ORDER defect: `strip_html_blocks` ran before the truncation and blanked a `<!--` opener sitting inside an HTML block, leaving the truncation nothing to find — two lines, no backticks, defeating all five converted guards on the real 236 KB catalog with `markdownlint` green. Reordering to comments, fences, truncation, HTML blocks takes it to **14**. That residual is now a PINNED CEILING (`MAX_SILENT_PASS_SHAPES`) asserted by the fuzz as a test, so it can shrink but not grow in silence, and the number is in the primitive's own docstring rather than only in a commit message. **Why the two silent passes shipped at all:** `markdown-it-py` was not in `requirements-ci.txt`, so every renderer-agreement class reported `testsRun=0, OK (skipped=1)` — the one check able to catch a primitive/renderer divergence never ran, and failed OPEN. It is now pinned, and a test FAILS rather than skips when it is missing under pytest. `ci-guards` stays package-free, which is also why the reduction must stay stdlib: deriving it from the renderer's token stream would close the class properly but break the job that deliberately installs nothing. The census gap was closed the same way: `applies_reduction` proves a call NODE exists, and a call in a never-invoked helper, under `if False:`, or applied to a different variable all survive it, so every in-class guard must now REGISTER a live detector (or name what already executes one in `COVERED_ELSEWHERE`) — all three dead-call vectors re-attacked and failing | this PR |
| `scanner/tests/test_ci_branch_protection_codified.py` | Codified branch protection (`scripts/sync-repo-protection.sh`) + its nightly notifier (`protection-drift-watch.yml`) | the desired state keeps `DESIRED_CONTEXTS=["Lint","Security Scan Gate"]` (both required checks — an exact two-sided pin: dropping a context un-requires that aggregator, and silently *adding* a third required context is equally caught, proven by appended+prepended mutation self-tests), `DESIRED_ENFORCE_ADMINS="true"` (admins not exempt — no force-push to main), `strict` true and `require_code_owner_reviews` **false** (pinned exactly, so a flip in either direction is reviewable — see the script for why: with `required_approving_review_count=0` it only ever blocked non-owner-authored PRs, i.e. Dependabot's, and #388 sat BLOCKED at 22/22 green until it was reapplied by hand as #400), `set -euo pipefail`, and the default-arm dry-run; the `DRIFT DETECTED` marker contract holds on both producer (script) and consumer (`grep -q`) sides; the watch keeps `schedule:` + tooling-error `exit 1` and its `on:` block never gains a `pull_request(_target)` trigger (scheduled notifier, must not become a required PR check). Protects the #250/#251 codification | #256 |
| `scanner/tests/test_ci_dependabot_config.py` | `.github/dependabot.yml` update coverage + alpine version freeze | all four ecosystems stay declared (`github-actions`, `npm`, `pip`, `docker`) so no surface silently stops getting update PRs (OWASP CICD-SEC-3); the `docker` `ignore` keeps the `alpine` `semver-minor`+`semver-major` freeze that holds alpine on its py3.12 minor line — loosening it would let Dependabot propose the bump that ships py3.14 and crashes prowler (pydantic v1, incident #220). Distinct from `test_ci_dependabot_automerge.py` (guards the *workflow*, not this *config*) | #256 |
| `scanner/tests/test_ci_prowler_version_pinned.py` | prowler install pin in `Dockerfile` | prowler is installed via an exact `==` pin through the `PROWLER_VERSION` build arg (version-shaped value), never a bare unpinned `pip install ... prowler`. An unpinned spec silently backtracks to ancient prowler 3.11.3 (pydantic v1) on a newer Python and crashes at runtime (incident #237). Pins the *pinning*, so a lockstep version bump stays green | #258 |
| `scanner/tests/test_ci_trivy_version_pinned.py` | Trivy install pin + integrity in `Dockerfile` | Trivy is `curl`-downloaded from a hardcoded `ARG TRIVY_VERSION` that Dependabot's `docker` ecosystem cannot track. The guard asserts an exact version-shaped `TRIVY_VERSION` pin (no blank/second override), a pinned `v${TRIVY_VERSION}` download tag (never floating `/releases/latest/`), and a `sha256sum -c` integrity check on the downloaded binary. Pins the *pinning + integrity*, so a version bump stays green | P3 cleanup |
| `scanner/tests/test_ci_dockerfile_base_pinned.py` | Container base-image pins (`Dockerfile`, `Dockerfile.nginx`) | every `FROM` carries an `@sha256:` digest (OWASP A08 — no moving-tag swap); the prowler `Dockerfile` holds every `FROM alpine:` on the `alpine:3.20` (py3.12) minor line and resolves site-packages with the version-agnostic `find ... -name 'python3.*'` glob (no hardcoded `python3.<n>/site-packages`, #234). Complements `test_ci_dependabot_config.py` (config freeze policy) by locking the actual image | #258 |
| `scanner/tests/test_ci_changes_job_merge_base.py` | **Every** `changes` (Detect changed paths) job that diffs a PR base against its head computes changed files in a way that CANNOT hard-fail with `fatal: no merge base` (discovery-based: `lint.yml`, `security-scan.yml`, `dashboard-control-smoke.yml`) | The path-gating job diffs PR base↔head. A `--depth=1` base fetch + three-dot (`BASE...HEAD`) diff hard-fails with `fatal: no merge base` when the branch is behind a moved `main`, cascading to the Lint / Security Scan Gate aggregators and blocking the merge. The guard asserts the base is fetched WITH ancestry (not shallow-only) and the three-dot diff has a two-endpoint (`\|\|  git diff`) fallback, so a missing merge base degrades instead of failing **Scope widened (this PR):** the guard was `lint.yml`-only, which is exactly how the bug survived — the identical shallow-only shape was still live in `security-scan.yml` and `dashboard-control-smoke.yml`, and both hard-failed on the first PR branched from a `main` that then moved (`fatal: c8a89c8...e52f07e: no merge base`, runs 31150981399 / 31150982066). The two consequences differ and both are bad: `security-scan.yml` cascades to the REQUIRED `Security Scan Gate` and blocks the merge loudly, while `dashboard-control-smoke.yml` makes the smoke job report `skipping` — coverage silently lost, job reads green. Discovery is by SHAPE (`"$X"..."$Y"`, any variable names) over `_ci_guard_util.workflow_and_action_files()`; the first version keyed on the literal `"$BASE_SHA"..."$HEAD_SHA"` and hand-rolled the workflow glob, so the identical bug renamed to `"$BASE"..."$HEAD"`, or planted in one of this repo's two composite actions, was invisible (both proven green-while-defeated in the #401 adversarial review). Discovery, so a NEW workflow copying the buggy shape is caught rather than needing to be remembered; `_REQUIRED_IN_SCOPE` is asserted as a canary so a rewrite cannot silently drop a workflow out of reach and make the guard vacuous. | CI robustness |
| `scanner/tests/test_ci_compose_dashboard_hardening.py` | Dashboard container hardening (`docker-compose.yml`, `docker-compose.quickstart.yml`) | the network-exposed static-content dashboard service keeps its CIS hardening — `read_only: true` (+ tmpfs-backed writable paths), `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and `mem_limit`/`pids_limit`. Block-scoped so hardening on a sibling service can't satisfy it — and the scoping is now done on comment-STRIPPED text, because a sibling key written `redis:  # cache sidecar` (two-space indent) did not match the service terminator and merged the sibling into the dashboard block. Reproduced on the real `docker-compose.yml` (2026-08-07 audit): with all six directives deleted from the dashboard service, `missing_directives` returned `[]`; with the same sibling key written plainly it correctly reported all six. Quoted sibling keys (`"redis":`) terminate the block too. As a security toolkit, ClaudeSec must not silently regress its own container's posture | CI robustness, this PR |
| `scanner/tests/test_ci_npm_files.py` | npm package payload (`package.json` `files[]` allowlist) | `docs/` is NOT in `files[]` (it shipped ~38 MB of `.pptx` not used at runtime — incident #261); the six operator-only scripts keep their `!scripts/<name>` negations (cost-xlsx / license / PC-sheet / full-asset-sync / gsheet-auth×2 — else internal tooling publishes to the public registry); `scripts/` stays included (so the negations have effect) and `CHANGELOG.md` stays shipped. `.npmignore` cannot express these — paths under a `files[]` dir override it (confirmed via `npm publish --dry-run`) | #262 |
| `scanner/tests/test_ci_provenance_verify.py` | Published-package supply-chain monitor (`provenance-verify.yml`) | the workflow keeps a `schedule:` trigger (periodic check of the *published* artifact), keeps a `workflow_run` trigger on "Publish to npm" whose `types:` list still includes `completed` (verifies right after each release — the cadence that maps to when the artifact changes; a `workflow_run` key without `completed` would silently never fire), never gains a `pull_request(_target)` trigger (a zero-dep `npm audit signatures` adds no PR value and must not become a flaky required gate / write-token foot-gun) — matched bare OR quoted (`"pull_request_target":`), with the explicit-key `? pull_request_target` form failing closed, since both re-added the trigger past the bare-only regex, and still RUNS `npm audit signatures` — matched in shell **command position** with whole-line comments dropped and quoted-string matches rejected, because the workflow names the command in four of its own comments and in two `echo "::error::…"` strings, so the former bare-substring check stayed green after the real invocation was deleted (inert-guard class; mutation self-tests pin the gutted-workflow case). Verifies npm registry signature + SLSA provenance, OWASP A08 | #263 |
| `scanner/tests/test_ci_injection_surface.py` | No GitHub Actions script-injection surface in any `.github/workflows/*.yml`/`*.yaml` **or composite action** (`.github/actions/**/action.yml`) | no documented-untrusted `${{ github.event.* }}` context (PR/issue/comment/review/discussion title·body, commit message, `head_ref`, `pages.*.page_name`, …) is interpolated DIRECTLY into a `run:` shell body — the OWASP CICD-SEC-4 / GitHub script-injection RCE class. Scans only `run:` bodies (inline + `\|`/`>` block scalars), threshold at the `run:` column so sibling `env:`/`with:`/`if:` keys aren't slurped; `env:`-block and expression-context (`if:`) interpolation and trusted contexts (`github.sha`, `needs.*`) are NOT flagged. Scans workflows AND composite actions — a composite `steps[].run` is shell too, and a planted `${{ github.event.pull_request.title }}` in one left the guard green (two composite actions exist here). The `run` key is matched plain or quoted (`"run":`), and FOUR tripwires FAIL CLOSED on shapes a line scanner cannot reassemble — multi-line flow scalar, a `${{ }}` split across physical lines, the explicit-key `? run` / `: cmd` form, and a multi-line QUOTED inline scalar. The last was a live bypass found by the 2026-08-07 stripper/haystack audit: collection of an inline scalar ends at the first comment-only line, which is EXACT for a plain scalar (PyYAML: a plain scalar cannot resume after a comment — ParserError) but wrong for a quoted one, where `#` is literal content and the scalar keeps folding. PyYAML resolved `run: "echo` / `# not a comment` / `${{ github.event.pull_request.title }}"` to one command carrying the untrusted context while `injection_violations` reported nothing and no tripwire fired. Zero hits across all 18 scanned files, so failing closed on the shape is free. Direction: presence-of-violation; mutation self-tests prove it fires on inline + block-scalar + quoted-key injection, that each tripwire fires on its shape, and that it stays quiet on the `env:` safe-fix and on a YAML comment beside a `run:`. Incident: `npm-publish.yml` inline `VERSION=` (hardened #266); `og-meta-verify.yml` is `pull_request`+`pull-requests:write` | #270, #391, this PR |
| `scanner/tests/test_ci_npm_oidc_floor.py` | OIDC npm-CLI floor pin in `npm-publish.yml` + `provenance-verify.yml` | both workflows' `npm install -g npm` self-upgrade pins the trusted-publishing floor `npm@'>=11.5.1'` (version-shaped) and is NOT a bare `npm@latest` — OIDC `npm publish --provenance` / `npm audit signatures` break below npm 11.5.1, and Node 22 ships npm 10.x, so the floor must be a *visible* pin (Dependabot cannot track a runner binary installed by a shell command). Reverting to `@latest` trips it, and so does pinning BELOW the floor. Ratcheting the floor up is a PAIRED EDIT — the workflow pin and `FLOOR` here must move together or the guard fails; the catalog and the guard docstring both used to claim ratcheting "stays green", which was never true (`assertIn(FLOOR)` cannot see `>=12.0.0`). The behaviour was right and both descriptions were wrong — a reminder that a row is documentation, not evidence. **Comment evasion (fixed 2026-08-10):** whole-line stripping only, so `npm install -g npm@'>=10.0.0'  # OIDC floor is 11.5.1` was not `@latest` AND contained `11.5.1` — the pin could be dropped a full major below the OIDC floor with this guard green and the publish failing only at runtime. Now strips the trailing SHELL comment (`strip_inline_comment_sh` — bash needs no space before `#` after `;`) BEFORE matching, so a commented-out upgrade line cannot satisfy the canary either. Mutation self-tests: `@latest`, short `npm i -g` form, lowered pin, deleted step, trailing-comment and metachar-adjacent-comment evasion, plus a no-false-alarm case for a `#` that is not at a bash word boundary (OWASP A08; SSDF PW.4) | #264 |
| `scanner/tests/test_ci_docker_image_size_gate.py` | Docker image-size cap in `lint.yml` (`dashboard-regression-check`) | the `max_mb=N` size gate is present, breaches the build (`size_mb -gt max_mb` → `exit 1`), and `N <= 600` MB — locking in the ~513 MB scanner image achieved by prowler-provider stripping (was 1.47 GB, cycle #217-#237, issue #11). Loosening the cap back toward the old 1.8 GB or re-adding a stripped ~700 MB provider would slip through; tightening DOWN stays green (CIS Docker Benchmark — minimal image surface). The `exit 1` assertion is scoped to the breach `if … fi` block by balanced depth — unscoped it was satisfied by any of `lint.yml`'s dozen unrelated `exit 1` lines and could not detect removal of this gate's own exit (inert-guard class). Comment-evasion-proof for BOTH the `max_mb` cap and the `exit 1` scan: the whole scan routes through the bash-aware `strip_inline_comment_sh`, so the `;#exit 1` metachar adjacency #383 recorded as a KNOWN OPEN under-strip is closed (primitive from #376) | #11 |
| `scanner/tests/test_ci_lighthouse_perf_gate.py` | Lighthouse Performance/SEO/A11y gate (`lighthouserc.json`, consumed by `lighthouse.yml` against live Pages) | each of `categories:{performance,seo,accessibility}` keeps an `error`-level floor `minScore >= 0.9` (demoting to `warn`/`off` or lowering the floor trips it; ratcheting UP stays green — verified by a mutation test, not just asserted), and `collect.numberOfRuns >= 3` so lhci asserts on the MEDIAN run — reverting to a single run re-introduces the cold-vs-warm-CDN variance that would make the hard Performance gate flaky. Adds the Performance floor from issue #19 (live baseline 0.93 cold / 1.00 warm, 2026-06). **Made non-vacuous 2026-08-10:** the 2026-07-28 audit cleared this guard as "comment-evasion inapplicable by construction (strict `json.loads`)" — true, and beside the point, because nothing proved the assertions fired at all. They were written inline against the real file, so a detector that always passed was indistinguishable. Now expressed as `category_violations()` / `runs_violations()` with mutation tests for a deleted category, `warn`, `off`, a lowered `minScore`, a missing `minScore`, the severity-less bare-object form, and `numberOfRuns: 1` — each also proven against a mutated real `lighthouserc.json`. Malformed rules are now REPORTED rather than raising `AttributeError`/`IndexError`: a gate of the wrong shape is not enforcing, which is a finding, not a test error | #19 |
| `scanner/tests/test_ci_plugin_skills_cli_parity.py` | Marketplace plugin skill ↔ CLI subcommand parity (`.claude-plugin/marketplace.json` ↔ `bin/claudesec-cli.sh`) | every `skills[].command` is `npx claudesec <sub>` where `<sub>` is a real `case` arm in the CLI — a skill pointing at a non-existent/typo'd subcommand would make that installed slash command silently fall through to usage for every user (the manifest and the CLI have no compile-time link); and the `{scan,prowler,compliance,dashboard,setup}` arms stay wired so a CLI refactor cannot silently drop a published surface. Adds the `/prowler` + `/compliance` commands from issue #20 | #20 |
| `scanner/tests/test_ci_lychee_config.py` | lychee link-check exclude allowlist single-source-of-truth (`lychee.toml` ↔ `lint.yml` `link-check`) | `lychee.toml` (undotted, auto-discoverable) exists and the dotted `.lychee.toml` does NOT (a dotted config is never auto-discovered, so it silently goes stale — the original drift); the `link-check` job wires `--config lychee.toml` and carries NO inline `--exclude`/`--exclude-path` flag (so the allowlist cannot drift back into a second copy); `lychee.toml`'s `exclude` includes the release-time `compare/` entry the inline list was missing (the CHANGELOG compare-URL 404 fix) and keeps `node_modules` in `exclude_path`; and `lychee.toml` stays in BOTH the `scanner` and `markdown` change-detection buckets of the `changes` job, so a `lychee.toml`-only PR still triggers this guard AND a live link-check (else the allowlist could change unvalidated at PR time). Comment-stripped + job-scoped; the `v0.23.0` binary pin is owned separately by `test_ci_gate_topology.py` (OWASP CICD-SEC-7) | this PR |
| `scanner/tests/test_ci_lychee_redirect_sweep.py` | Monthly `lychee-redirect-sweep.yml` stays a scheduled, notifier-only backstop that actually surfaces redirects | workflow exists; `on:` keeps `schedule:`/`cron:` + `workflow_dispatch` and has NO `pull_request` trigger (a broad external-URL fetch on every PR would flake and, once required, block merges — the notifier-only invariant); `permissions: issues: write` (self-healing tracking issue); the lychee run reuses `--config lychee.toml` (single-source excludes) and keeps BOTH teeth — `--max-redirects 0` (report 3xx instead of following to its 200) and strict `--accept '200..=299'` (widening toward the PR job's `100..=599` re-hides rot); `fail: false` (findings become an issue, not a red run); `lycheeVersion: v0.23.0` shared binary pin. Comment-stripped (OWASP CICD-SEC-7). **Two of those checks were LIVE bypasses until this PR, both the presence-is-not-attribution class.** `setUpClass` argued a comment-stripped whole-file view was "fine for non-arg invariants (permissions, `fail:`, version pin, triggers) — none of those tokens are echoed as run-script strings", which was the wrong risk model: the exposure is not an echo, it is the token living in the WRONG STRUCTURE. Measured green-while-defeated on the real file, PyYAML confirming each mutation took effect: (1) the entire top-level `permissions:` block deleted (`permissions: None`) with the byte-identical `issues: write` / `contents: read` lines re-planted inside a step's `env:`, where they are environment variables granting nothing → `15 passed`, i.e. every `gh issue` call would 403 and the self-healing tracker would silently never open; (2) the lychee step's `with: fail:` flipped `false`→`true` (`with.fail = True`) with `echo "fail: false"` left in a `run: \|` → `15 passed`, i.e. link rot turns the schedule red instead of opening an issue, the exact fatigue outcome the setting exists to avoid. Now: permissions read as DIRECT CHILDREN of the one top-level key via the shared `top_level_mapping`, with a duplicate or `? permissions` block REPORTED rather than resolved, and `fail: false` read from the single `lycheeverse/lychee-action` step's own block (matched on the repo slug, not the pinned SHA, so a Dependabot bump cannot orphan the lookup into a "step not found" false alarm). Both bypasses plus the `#`-commented `fail:` direction are pinned as mutation self-tests — the comment case is not hypothetical, a first probe of it hit one of this workflow's own header comments 54 lines above the real key and proved nothing | this PR |
| `scanner/tests/test_ci_provider_labels_sync.py` | Prowler provider label maps have a single source of truth (`scanner/lib/dashboard_providers.py` ↔ `scanner/lib/output.sh`) | the bash `case` in `output.sh` (`_prowler_dashboard_summary_provider_label`) has EXACTLY the same slug→label pairs as the canonical `PROVIDER_LABELS` — after the refactor consolidated four drifted inline Python dicts into `dashboard_providers.py`, the bash mirror is kept in place for perf (called in a loop) but must not drift; also asserts the shared constants stay complete and consistent (`PROVIDER_LABELS` 16 entries; `PROVIDER_LABELS_SHORT` differs from full ONLY by `kubernetes` → `K8s`, the intentional compact-table distinction; `PROVIDER_SUBTAB_MAP` 7 known keys; `PROWLER_SELECTABLE_ORDER` 7 known keys in the locked selector order). Parser ignores the `*)` default arm and has a mutation self-test | this PR |
| `scanner/tests/test_ci_diagram_gen_canonical_sync.py` | `scanner/lib/diagram-gen.py` single-sources security domains + compliance frameworks | diagram-gen imports `ARCH_DOMAINS` from `dashboard_arch` and `COMPLIANCE_FRAMEWORKS` from `dashboard_compliance`, has NO inline `ARCH_DOMAINS = [` reassignment and NO hand-rolled `frameworks = ["..."]` string list (it derives `frameworks = [f["name"] for f in COMPLIANCE_FRAMEWORKS]`); functional check asserts the loaded module's `ARCH_DOMAINS` IS the canonical object (imported, not copied) — the diagram previously drifted to a stale 6-domain / 6-framework mis-versioned subset (same bug-class as the removed `dashboard_compliance` inline `COMPLIANCE_CONTROL_MAP` fallback). Comment-stripped + mutation self-test (OWASP A08) | this PR |
| `scanner/tests/test_ci_doc_pin_restatement.py` | That this catalog REFERS to a pinned version rather than SPELLING it — no `<pkg>==<ver>` literal for any package this repo pins in a tracked `requirements*.txt` | #550 moved the renderer oracle to a new markdown-it-py release and updated every place the version is CONSUMED, and this document went on asserting in the present tense that the canary job installs the old one. False from the moment that PR merged, and caught by nothing: `test_ci_catalog_doc_sync.py` compares guard NAMES, and no other reader of the prose looks at versions at all. #551 deleted the claim instead of updating it; this keeps it deleted. **SCOPE IS ONE SPELLING ON PURPOSE.** The catalog also names eight `vX.Y.Z` tags and those stay legal — they are incident narrative, and one of them quotes a WRONG version deliberately because a stale comment on a fresher SHA is what that incident WAS. Banning it would forbid prose this document needs, and the parity alternative (every version named here must match reality) fails on that same line and then wants an exemption list, which is the ladder ADR-001 §5 says to stop climbing. All eight were verified accurate when this landed. **A RAW SCAN IS CORRECT HERE AND WRONG NEXT DOOR:** siblings read rendered Markdown because a row hidden in a comment is a silent PASS for a presence check; for an ABSENCE check the direction flips, over-finding unrendered text is a loud false FAILURE, so a pin smuggled into an HTML comment trips this — pinned by a mutation test. Non-vacuity matters more than usual because the ban matched ZERO lines the day it landed: four fixtures plant the defect back (the shipped shape, the comment-hidden shape) and require the two legal shapes (narrative tags, packages this repo does not own) to stay unflagged. A fifth asserts the package list is non-empty, since an empty set matches nothing and would report success having checked nothing. Severity is documentation, not a gate: nothing executes this file, so a stale version misleads a reader rather than turning a check green — which is why the guard is narrow and cheap rather than a doc-vs-reality oracle | this PR |
| `scanner/tests/test_ci_decode_boundary_handlers.py` | No `try` under `scanner/lib/`, `scripts/` or `hooks/` may guard a bytes→str decode boundary with `json.JSONDecodeError` alone, AND every text read must declare its encoding | `UnicodeDecodeError` is a SIBLING `ValueError` subclass, **not** a `json.JSONDecodeError` (both asserted, not assumed), so `except (OSError, json.JSONDecodeError)` does not catch it and one bad byte propagates instead of degrading. AST walk: for every `try` whose handlers name `JSONDecodeError` and name no `ValueError`/`Exception`/bare handler, the body must contain no `open()`/`read_text()`/`.decode()` call that lacks an `errors=` argument. **Measured incidents this generalises:** one `0x80` in a history file aborted the whole dashboard build via `load_scan_history` (#485); `diagram_data.load_prowler_files` had no `encoding=` at all and lost the whole provider (#484); `build-dashboard.py`'s OCSF reader reported 3 real FAILs as 0 (#486); `_github_api_json`'s `resp.read().decode("utf-8")` escaped its own handlers AND all three callers' tuples. ACCEPTS EITHER FIX — widen the handler to `ValueError` (right for caches/reports/inventories, where degrading to "no data" is correct) or pass `errors=` at the decode site (right for EVIDENCE readers, where dropping the file under-reports findings). Deliberately does NOT flag a `try` whose body only sees an already-decoded `str`: `_parse_ocsf_json`'s `raw_decode` resync and the NDJSON `json.loads(line)` in `load_datadog_logs` cannot raise `UnicodeDecodeError`, and their enclosing `open()` IS checked. Allowlist is checked as a SUPERSET (`hits <= known`), never equality, so a site disappearing because it got fixed cannot fail the guard; it holds exactly one entry, `dashboard_auth._load_saas_sso_stats`, which PR #472 rewrites with the same rationale and which is human-review gated as authentication-facing. **Scope widened after the duplicate-implementation scan**: `scanner/lib` alone missed FOUR more sites under `scripts/`, two of them independent Prowler OCSF readers (`asset-gsheet-sync.load_prowler_results`, `full-asset-sync.collect_prowler_summary`) — this repo has **seven** independent OCSF readers. The guard now also asserts the cheaper half of the same invariant: no `open()`/`Path.read_text()` in the scanned tree may omit `encoding=`, because no handler can fix a locale-dependent read (started as a build-dashboard.py-only check in #486; the scan found 18 tracked sites across 8 files). Scans only files `git ls-files` reports, NOT the raw filesystem: `.gitignore:133` excludes a local operator script, and a filesystem walk would make the guard red locally and green in CI — the divergence that trains people to ignore a guard. Falls back to the walk if git is unavailable, so a tarball export still gets a real check. `PIL.Image.open` is exempt by receiver (it shares the name and takes no `encoding`, so it would be reported forever with no possible fix); binary-mode `open` is exempt because it cannot decode. Vacuity canaries: every scan dir must exist, any dir that HAS Python must contribute it (`hooks/` is shell-only today and its Python-free state is asserted, not assumed, so "hooks contributed nothing" cannot quietly become a real gap), >30 files scanned, and scanned ⊆ tracked. Six detector tests: the forbidden handler shape fires, both legitimate fixes are accepted, a str-only body is not flagged, and the encoding detector fires on bare `open(p)`/`read_text()` while exempting `encoding=`, `"rb"` and `Image.open` | this PR |
| `scanner/tests/test_ci_collector_table_completeness.py` | The block-collector ENUMERATION itself — every indentation-based collector has a verdict row | derives the collector list from source (`len(x) - len(x.lstrip())` and the tab-expanded `expandtabs(8)` form `test_ci_injection_surface` uses) and diffs it against the "Block-collector enumeration" table. #419 found the same defect in FIVE collectors at once because nobody had the list, so the list is the control — and a hand-maintained list of parsers is exactly the shape that went stale twice before (#411's backlog listing seven solved problems as open; #413's "already guarded" verdict that had gone false). Direction is COMPLETENESS ONE WAY: a detected collector with no row fails; EXTRA rows are allowed and asserted to exist, because the table also records collectors with no indent math of their own (drift-watch strips before splitting; npm-publish was converted to `block_ends_at`) and failing on those would demand deleting the verdicts worth keeping. Detection is deliberately broader than "has a bug" — most verdicts are "correct as-is" — since over-reporting costs one row and under-reporting is a parser nobody audited. Does NOT check a verdict's CONTENT; that is not mechanizable and is what the audit is for. Two vacuity canaries (the section must parse; detection must find >= 5 collectors including three named ones) and six detector mutation tests. Self-excluded by name, because this file carries the indent shape as a regex LITERAL. **Compares against `[block_collectors].modules` in `ci-guard-inventory.toml`, not the prose table, as of the PR below.** Locating a section by TITLE and regex-scanning its rows was two defect sources at once: rows hidden by any of the four Markdown constructs counted as enumerated (silent pass), and an ordinary `# shell comment` inside a fenced example matched the terminator `^#+\s` and ENDED the section early so every row below went unread (false alarm). Both were measured in #529 and both are now unreachable — there is no section to locate. The published table is checked against the same list by `test_ci_catalog_doc_sync.py`, which is where those two parser cases now live | this PR |
| `scanner/tests/test_ci_compliance_framework_sync.py` | README's `Frameworks Scored in the Compliance Report` table names every framework `COMPLIANCE_CONTROL_MAP` scores, with each one's real control / N-A / scored counts | EQUALITY BOTH WAYS, code-authoritative: a framework in the map with no README row fails, a row naming a framework the map does not hold fails, a renamed map key fails, and any of the three counts drifting fails. **The drift was real and unguarded** — measured 2026-09-22 on `main`, the map held eight frameworks while README said `CMMC` **zero** times and `800-171` zero times, though `CMMC 2.0 Level 2` shipped 14 controls, its own `test_cmmc_native_map.py`, and a section of `docs/guides/compliance-mapping.md`; `PCI-DSS v4.0.1`, `NIST 800-53 Rev5` and `KISA ISMS Simple` were missing from the framework table too. Third instance of one class in three cycles after #561 (check counts) and #567 (slash commands), on the surface those two left unguarded. **The older `Supported Frameworks` table is deliberately NOT the subject** — it is wider on purpose (`OWASP Top 10` is a check category, `ISO 42001` and `NIST CSF` have guides, none of the four is a map key), so a `map == that table` assertion would demand four rows be deleted that a reader is right to see; the claim is split instead and this binds to the narrow one. Rows carry the map key VERBATIM in a code span, so the comparison is exact string equality — no normalisation that could accept `SOC 2` for `SOC 2 (TSC)`, which matters because a native compliance match is framework-level and a renamed key marks every control FAIL. Distinct from `test_ci_compliance_doc_table.py`, which pins SOC 2 KEYWORDS in the GUIDE: different document, different subject, no overlap. The map is read with `ast.literal_eval`, never imported, so it neither moves the measured coverage gate nor needs packages in `ci-guards`; `test_the_map_is_a_literal_this_can_read` FAILS rather than skips if that stops being true, because an empty map compares equal to an empty table and every assertion would pass while checking nothing. Rows are read from `rendered_markdown`, so a row hidden from readers fails as MISSING, and the section slice is bounded at the next heading so an unbounded scan cannot adopt the next table as its subject (the #567 bug). CANARIES: the map source exists, the literal parses non-empty, no framework has zero controls (a `0 \| 0 \| 0` row would agree with an empty map), and the README table parsed at least one row. Mutation-verified thirteen ways, all red: CMMC row deleted, a count falsified, table in a closed `<!-- -->`, an unterminated `<!--` above it, table in a fence, heading deleted, a new framework added to the map only, a map key renamed, one control flipped to `assessable`, the CMMC row rewritten as an HTML `<table>`, the real table deleted with a complete decoy planted below the next heading, and BOTH duplicate-heading shapes. **A pre-merge adversarial pass found the thirteenth and it was a real green-while-defeated** — the slice took the FIRST matching heading, so a duplicate planted ABOVE carrying the correct table left all 8 assertions green while the real section published `KISA ISMS-P \| 110 \| 0 \| 110`, every control assessable against a true 29 of 44. `doc_rows` now requires the heading to occur EXACTLY once and `test_the_section_heading_is_unique` names it; `test_ci_slash_command_sync` had already asserted the same uniqueness for the same reason (`str.find` takes the first occurrence, a presence check is satisfied by any, and those need not be the same one) — the lesson was on file and this guard shipped without it. A decoy AFTER the next heading with the real table intact is correctly IGNORED, which is the bound working, not a miss | this PR |
| `scanner/tests/test_ci_compliance_keyword_guard.py` | `compliance-map.py` control `checks` keyword lists stay free of substring-false-positive tokens (`map_compliance()` marks a control FAIL on a plain substring match, so an over-broad keyword mis-attributes unrelated findings) | REGRESSION PINS: the specific over-broad tokens removed by this PR stay removed from their controls (`policy` from ISMS-P 1.1.1/2.1.1 + ISMS-Simple S-1.1/S-2.1; `api` from 2.6.3; `hsm` from 2.7.2; `waf`+`endpoint` from 2.10.1; `endpoint`+`edr` from 2.10.8; `transfer` from PII cross-border 3.3.4; `port` from CIS-4.1; `node` from CIS-K8s-4.1) AND each edited control keeps >=2 checks (a future edit cannot gut it). COLLISION GUARD: no keyword anywhere in the map is a PROPER substring (keyword != word, so an intended equal-match like 2.6.3/`session` or 2.10.5/`transfer` is not flagged) of a curated benign Prowler-adjacent word list (`support`/`report`/`transport`/`export`/`nodejs`/`node_modules`/`apigateway`/`capital`/`software`/`endpoint`/`dialog`/`login`/`transfer`/`session`); the 12 short (<=3 char) acronyms {cve,iam,kms,mfa,pii,ssl,ssn,sso,tls,vpc,xss} verified NON-colliding so ALLOWLIST is empty. Mutation self-tests: an injected fake `port` keyword fires the detector, and an equal-match keyword stays unflagged (OWASP CICD-SEC-7) | this PR |
| `scanner/tests/test_ci_kisa_control_alignment.py` | KISA ISMS-P control ids in `compliance-map.py` name the same requirement as the repo's own reference table `docs/compliance/isms-p.md` | Four ids were labelled with the WRONG requirement since the table was written, and #451 made it consequential by attaching Prowler's requirement→check data to them — 203 real checks scored against controls naming a different requirement: `2.6.1` 접근권한 관리 vs 네트워크 접근 (106 checks), `2.9.3`/`2.9.4` 로깅↔백업 **swapped** (24 and 59), `2.10.8` 악성코드 vs 패치관리 (14). This is the "attach real checks to the WRONG controls silently" failure `prowler_native_map.py` refused to ship CIS over, already live in a framework nobody re-checked; it also produced two false conclusions cited for weeks (the CMMC plan's "2.9.4 백업·복구 0/58" and "2.10.8 악성코드 0/14" were arithmetic against the wrong requirement). After relabelling, at Prowler 5.30.1: 2.9.3 0/24→20/24, 2.9.4 0/59→41/59, 2.10.8 0/14→14/14, 2.6.1 21/106→44/106, framework agreement 31.5%→48.8%. ASSERTS: equality of the Korean requirement title (English gloss and spacing normalised away) for every id the two files share; ids present in only one are not compared, since the guide lists all 100+ requirements while the scanner maps a technical subset. CANARY: ≥50 guide rows parsed and ≥25 ids actually compared, plus a named pin that the four realigned ids stay realigned — a reformatted guide otherwise passes vacuously. KNOWN_DIVERGENCE (`2.8.4`, `2.8.6`, `2.11.5`) is pinned to stay divergent, so a fixed entry must be removed rather than silently masking a later regression on the same id. Needs no Prowler install — the drift is visible between two in-repo artifacts. Parser has its own positive/negative/swap self-tests (OWASP CICD-SEC-7). Reduced to RENDERED Markdown: it read raw text, so a control row hidden by any of the four constructs still aligned against the scanner while the published guide showed the reader nothing. `guide_titles()` now takes an optional `text` so the vector tests drive the REAL detector instead of a surrogate | this PR |
| `scanner/tests/test_ci_compliance_doc_table.py` | The SOC 2 series table in `docs/guides/compliance-mapping.md` stays equal to `COMPLIANCE_CONTROL_MAP["SOC 2 (TSC)"]` — an operator-facing guide that names detection tokens as live is only useful if it is true | EQUALITY BOTH WAYS: every series' documented keyword list equals the source list exactly and in order, so an edit to either side trips (a one-directional `doc ⊆ source` check would let the doc silently drop tokens, which is how CC1/CC2/CC9 came to read `—`). Plus a token-presence assertion (nothing documented may be absent from the source) and a named pin that `default` stays out of CC5, the one published token a sibling guard actively rejects. Every one of the nine rows was wrong when this landed: `sso`/`vulnerability` were the pre-#447/#452 spellings those PRs narrowed to `_sso`/`vulnerab`, `sast` never existed in the source, `branch_protection` was filed under CC6 instead of CC8, and CC1/CC2/CC9 showed `—` while carrying real keywords. CANARY: asserts nine `CC` rows were actually parsed, so a reformatted or moved table fails loudly instead of passing vacuously; the row regex is line-anchored so prose mentioning a series is not read as a row, and has its own positive/negative parser tests. The native-check COUNTS in the same table are explicitly NOT pinned here (they are a property of the installed Prowler package) — `test_native_provider_scope.py::TestSoc2CountsAgainstRealProwler` covers those wherever Prowler is installed. Mutation-verified in both directions: re-adding `default`, reverting to `sso`/`vulnerability`, blanking a row to `—`, and editing the source list all fire (OWASP CICD-SEC-7). Reduced to RENDERED Markdown: this was the most exposed of the Markdown-scanning guards — not even a CLOSED `<!-- -->` was stripped, so a SOC 2 row commented out of the published guide still parsed as live and agreed with the code about a keyword list no reader can see | this PR |
| `scanner/tests/test_ci_docker_kcov_parity.py` | Local Docker kcov harness ↔ CI `scanner-shell-coverage` parity (`scripts/verify-shell-coverage-docker.sh` ↔ `lint.yml`) | the harness's `INCLUDE`/`EXCLUDE` declarations equal (as sets) CI's kcov `--include-pattern`/`--exclude-pattern`, and its `FLOOR` equals CI's enforced `threshold` — so the local pre-push mirror measures the exact same SUT files and floor as CI (drift already happened in #336: local `INCLUDE` was missing `checks_credentials.sh`, and `test_run_category_checks.sh` had to be added to `EXCLUDE` in both places at once). Also asserts CI's own tty vs non-tty kcov invocations use identical patterns (a single canonical value to compare). Comment-stripped (a pattern living only in a comment cannot satisfy the check) + mutation self-tests for each drift class | this PR |
| `scanner/tests/test_ci_scanner_check_counts.py` | README's `Scanner Categories` table states the number of checks each category implements, and the `Scanner CLI` paragraph states the real total | direction is EQUALITY and the CODE is authoritative: the README is the derivative, so adding a check without updating the table fails, and raising a stated number without adding checks fails. **The drift was real and unguarded** — measured on `origin/main`, `infra` said 16 against 18, `access-control` 6 against 10, `saas` 33 against 49, `network` the unverifiable hedge `5+` against 7, and the prose `~120+ checks` against 193. Nothing was red, because nothing compared them. **The unit is the DIRECTORY, not the ID prefix** (ADR-001 §5): a prefix→category table inside the guard is the same enumeration drift one level up, and it was measured wrong on the first attempt — enumerating `SAAS`, `SAAS-API` and `SAAS-ZIA` misses `AUDIT-001` in `scanner/checks/saas/`, understating the row by one. `scanner/checks/<category>/` needs no table because the directory names ARE the README's category keys; `test_the_categories_partition_every_id` pins the property that makes that sound (per-directory counts sum to the repo-wide unique count), so an ID shared between two categories or emitted outside any category fails rather than skewing a row silently. **Markdown residual, closed rather than declared**: `doc_rows` reduces through `rendered_markdown` BEFORE it searches, so all four enumerated vectors make a row read as MISSING (a loud failure here, since the code is authoritative — the inverse of the catalog guards' failure mode). The measured 14-shape residual, where the reduction keeps a row a browser does not show, is closed by `TestTheTableAgreesWithTheRenderer`, registered in `_ci_canary_runner.ADJUDICATORS` / `CANARY_CLASSES` so `renderer-canary` runs it by name with the pinned oracle. The `prowler` row is exempt BY NAME in `UNIT_EXEMPT` because its cell states 16 PROVIDERS, not checks (the integration emits 15 IDs — a different number of a different thing); that 16 is already pinned at its source by `test_ci_provider_labels_sync`, and two tests assert the exempt row still exists and still does NOT state a bare count, so the exemption cannot come to excuse nothing. **Three more defects found by independent verification, all measured.** (a) The extraction pattern `[A-Z]+(-[A-Z]+)?-[0-9]+` missed FIVE real IDs — `TRIVY-CRIT`/`-HIGH`/`-MED` have no numeric tail and `PROWLER-K8S-001`/`PROWLER-M365-001` carry digits inside a middle segment — understating `network` as 7 against 10, `prowler` as 15 against 17 and the total as 193 against 198. Widened, and pinned BY ID rather than by count so editing the numbers cannot turn it green again. (b) The comment on that pattern asserted the extraction was "complete rather than best-effort" because a sweep found no non-conforming call site. The sweep was `git grep -hoE` with a `\b` word-boundary before the helper alternation, and **git grep's ERE does not support `\b`, so it matched ZERO lines**; piping nothing into `grep -v` prints nothing, and nothing was read as a clean result. A vacuous measurement with no canary on its own denominator, which is precisely what ADR-001 §4 means by proving the harness can go RED first. The correct sweep returns 666 lines. The claim is now a scope statement: these are LITERAL IDs, and three call sites assemble the ID at runtime (`${check_id_prefix}-...`) where no literal scan can follow. (c) That same comment claimed `test_the_categories_partition_every_id` covered pattern blindness. It cannot, and the claim is self-contradicting — an unseen ID is missing from BOTH operands, so `sum(per-dir) == len(repo-wide)` still holds, verified green while all five IDs were invisible. `test_the_extraction_sees_every_call_site` is that axis closed, by classifying EVERY literal first argument to the four helpers as either a counted ID or a declared runtime assembly; anything else fails by name. Its own limit is stated in place: `_ANY_CALL` is still a pattern, complete over `<helper> "<literal>"` by the shell grammar but not over a renamed helper. Comment stripping (`strip_inline_comment_sh`, ADR-001 §1) landed with the widening, since a live `# warn "..."` documentation line at `scan-tools.sh:48` becomes countable exactly when the pattern loosens. **Two defects found by an earlier inverse-mutation pass and fixed, both measured:** (1) the row matcher was UNSCOPED, so any three-column README table with a backticked lowercase first cell parsed as a category — an ordinary options table row `\| verbose \| 0 \| chatty \|` made the guard report a category with no directory, a false positive that passed only because no such table existed yet in a 1000-line README. `doc_rows` is now bounded to the `### Scanner Categories` section (ADR-001 §2), reducing BEFORE slicing so an unterminated opener above the heading still swallows it. (2) every comparison derived both sides from the tree, which is blind in one direction: deleting `scanner/checks/saas/`, its row AND retotalling to `10 categories (144 checks)` left all 19 tests GREEN — a silent loss of 49 checks, a quarter of the scanner, because internal consistency was exactly what the deletion preserved. `KNOWN_CATEGORIES` is now a literal FLOOR: additions need no edit, but a removal fails until a human deletes the name, which is the reviewable moment. **The extractor deliberately does not pre-filter on the asserted value** — the count group matches empty, so a row whose number is deleted survives extraction and fails at the assertion rather than vanishing before it. Reachability needs no `lint.yml` edit, verified against the matchers: `scanner/checks/**` hits the `scanner` bucket (pytest) and `README.md` hits `ci_config` via `[^/]*\.md$` (`ci-guards`). stdlib-only, no `scanner/lib` import. Ten inverse mutations (0 vacuous) and four negative controls, plus a renderer non-vacuity canary | this PR |
| `scanner/tests/test_ci_slash_command_sync.py` | The slash commands README's `Claude Code slash commands` block advertises are exactly the tracked `.claude/commands/*.md` files | direction is EQUALITY with the FILESYSTEM authoritative: a command file is what Claude Code loads and the README restates it, so advertising a name with no file fails AND shipping a command nobody lists fails. Neither direction is the safe one — an unlisted command is undiscoverable, a listed non-existent one is a broken instruction. **The drift was real and unguarded** — measured 2026-09-21 on `main`, the block listed seven names of which FOUR (`/prowler`, `/compliance`, `/audit`, `/team-scan`) had no definition anywhere, while five that exist (`/compliance-check`, `/hotfix`, `/new-guide`, `/pipeline-review`, `/scanner-feature`) were unlisted. `/prowler` and `/compliance` are the trap: `grep` finds both in `package.json`, which reads like a definition and is actually the npm KEYWORDS array — the CLI really does have `npx claudesec prowler`, so the names are real but not as slash commands, which is exactly the confusion a list under that heading creates. **The Markdown reduction is built by hand here, and the first version of it was DEFEATED**: `rendered_markdown` strips fenced code among its four evasions and this list LIVES in a fence, so reducing with it would delete the subject and make every run read as "block missing". The first attempt therefore checked only the section MARKER against the reduced text and read the names from RAW text — and the marker is not the subject. Hiding the FENCE while leaving the bold marker visible passed the check and still returned all eight names, measured on the real README against the repo's browser oracle (markdown → HTML → consume comments; a containment check over the HTML string calls both of these "visible" and is exactly the mistake that oracle exists to prevent): an unterminated `<!--` between the marker and the fence, and the fence wrapped in a closed `<!-- -->`, each left the guard at eight names with both assertions passing while `/scanner-feature` was invisible to a reader. The shipped version composes the two COMMENT primitives only — `truncate_at_unclosed_html_comment(strip_html_comments(text))`, comments removed and fences kept — and reduces the whole region so marker AND fence are inside what gets reduced; `advertised_block` then requires the fence to open IMMEDIATELY after the marker (blank lines aside) and accepts `~~~` as well as backticks. That bound is the second half of the same lesson: taking "the next fence anywhere below" meant deleting the intended fence silently adopted the `Options` block while `test_the_section_is_still_findable`, the canary written for exactly that edit, kept passing — harmless only because those lines start with `npx`, and a `/name` in any later fence would have been collected. Uniqueness is asserted too (`reduced.count(MARKER) == 1`): `str.find` takes the first occurrence while a presence check is satisfied by any, and those need not be the same one. **Two residuals, both OVER-STRIP** (loud failure, never a silent pass) and enumerated so the next audit does not re-derive them: a `<!--` written as sample code in a fence above the section truncates the document (28 fences in README, 0 contain one), and commenting out the marker alone leaves the fence rendering while this reports it gone — correct, because without the heading nothing identifies which fence is the list, and guessing is what produced the `Options` bug. Scoped to the one section (ADR-001 §2) because `npx claudesec scan` and other command-shaped tokens appear elsewhere — pinned by `test_deleting_the_fence_does_not_silently_adopt_a_LATER_one`, which asserts both that the block reports GONE and that a `/name` planted in the `Options` fence is not adopted (the earlier `test_prose_outside_the_block_is_not_collected` inserted its probe AFTER the closing fence, where the non-greedy match had already terminated, so it was satisfied by construction and pinned nothing). `test_every_command_name_can_legally_be_advertised` closes the last one: `_ADVERTISED_RE` rejects uppercase, `_` and digit-first names, so a file like `Team_Scan.md` would be reported unlisted forever with a message telling the reader to do the impossible — it now fails as "rename the file" instead. The command set comes from `tracked_files()`, never a filesystem glob, so an untracked local `.claude/commands/scratch.md` cannot turn CI red-locally/green-in-CI. Six inverse mutations including both hiding shapes, plus a positive control on the extractor (`>= 4` real names) without which every absence assertion would be satisfiable by an extractor that returns nothing. stdlib-only, no `scanner/lib` import | this PR |
| `scanner/tests/test_ci_scanner_lib_reachability.py` | No NEW unreachable (dead) top-level function in the kcov SUT libs (`scanner/lib/{checks,checks_credentials,output,output_prowler}.sh`) | the bash coverage floor measures "executed by a test", not "reachable from the scanner", so a test-only function stays fully covered while being dead (the class removed in the dead-code PR: `compute_trend`, `load_scan_history`, `_html_findings_rows*`, `html_escape`, `api_key_found`, `compliance_map`). For each top-level SUT function the guard requires >=1 reference in the production corpus (`scanner/claudesec` + `scanner/checks/**` + `scanner/lib/**`), comment-stripped, own-def-line excluded, whole-word (a substring/comment does not count). Regression-pin: asserts the dead set EQUALS the documented `KNOWN_UNREFERENCED` baseline (`_prowler_dashboard_summary`, `count_files`, `datadog_validate_api_key` — removal candidates), so a NEW dead function fails AND a stale allowlist entry fails once it is wired-up/removed. Conservative (only under-reports), so it never false-blocks a reachable function. Mutation self-tests | this PR |
| `scanner/tests/test_ci_no_code_injection_regression.py` | No CWE-94 code-injection sites where a bash variable is interpolated directly into a `python3 -c "..."` program body OR an unquoted heredoc feeding an interpreter (`scanner/claudesec`, `scanner/lib/**`, `scanner/checks/**`, `scripts/**`, `hooks/**`) | for every DOUBLE-quoted `python3 -c "..."` / `python -c "..."` site (captured across multi-line bodies, comment-stripped first, concatenation-aware for adjacent quoted segments), flags a `$NAME`/`${...}`/`$(...)` bash expansion inside the program text — splicing a shell value into Python source before parsing is OWASP A03:2021 / CWE-94 injection. ALSO flags an UNQUOTED heredoc (`<<EOF`/`<<-EOF`) whose owning command is a code-executing interpreter (`python`/`python3`/`sh`/`bash`/`awk`/`perl`/`node`/`ruby`, basename-matched, continuation-line-aware) — a quoted delimiter (`<<'EOF'`/`<<"EOF"`) disables expansion and stays safe; a heredoc feeding a non-interpreter (`cat`, `kubectl`, `gh api`, ...) is data, not code, and is never flagged. Regression-pin: asserts the violation set EQUALS the `KNOWN_INJECTION_SITES` baseline, empty after this PR's fix (`scripts/run-prowler-k8s.sh`, `scripts/check-prowler-python-ceiling.sh`, `scripts/sync-scan-to-dashboard.sh` moved the value to the environment, read via `os.environ`), mirroring the #346 `output_prowler.sh`/`prowler_compliance_summary.py` fix. Single-quoted `-c '...'`, argv/stdin/env-var-passed values are explicitly out of scope (safe); quote-concatenation in a `-c` argument is best-effort covered for adjacent quoted segments only (unquoted concatenated runs are not content-checked). Mutation self-tests | this PR |
| `scanner/tests/test_ci_no_raw_output_interpolation.py` | The hand-built JSON / HTML / URL output-assembly sinks in `scanner/lib` keep routing tainted (env / filename / scanned-content) values through an escaper — a source-level regression pin complementing the per-sink behavior tests (`test_output_functions.sh` / `test_datadog_json_payloads.sh` / `test_prowler_dashboard_summary.sh`) | For each known sink, against comment-stripped + continuation-joined source: asserts the required escaper INVOCATION is present AND the specific known RAW-interpolation string is ABSENT. Pins `output.sh::print_json_summary` → `_json_escape_str "$SCAN_DIR"` (`"scan_directory"` not raw `$SCAN_DIR`, #361); `datadog.sh` → `_json_escape_str`/`_url_encode` on `dd_service`/`dd_env` (intake/query JSON #361 + `ddtags=` URL query #363, neither raw); `output_prowler.sh::_prowler_dashboard_summary` → `_prowler_html_escape "$label"` (#362, filename-XSS). Deliberately a narrow pin over KNOWN sinks, not a general raw-interpolation static analyser (false-positive-prone on numeric/enum fields). Mutation self-tests: a removed escaper usage and a reintroduced raw interpolation both fire the detector | this PR |
| `scanner/tests/test_ci_dashboard_control_smoke.py` | Dashboard control-liveness smoke stays hermetic, path-gated, and bounded for BOTH dashboards (`dashboard-control-smoke.yml` + `scanner/tests/{dashboard-control-liveness.mjs,test_dashboard_control_liveness.sh,asset-dashboard-assertions.js,test_asset_dashboard_control_liveness.sh,fixtures/asset-dashboard-data.json}`) | the workflow sets `CLAUDESEC_DASHBOARD_OFFLINE=1` (else the generator makes live GitHub API calls and can hang the job — #190) AND **each** harness wrapper self-exports it too (belt-and-suspenders, not CI-env-dependent); the `changes` job exposes a `dashboard` output and the `smoke` job is path-gated `if: needs.changes.outputs.dashboard == 'true'` (docs-only PRs skip the browser smoke; intentionally NON-required, a simple path-gate not an `always()` aggregator — that pattern is reserved for required checks per the paths-ignore/#186 incident); **each** browser step carries a per-step `timeout-minutes` (a hung headless Chrome can't burn the job budget) — asserted inside the isolated `- name:` step block that invokes THAT wrapper, because unscoped it was satisfied by the workflow's JOB-level `timeout-minutes` keys and could not detect removal of the per-step cap (inert-guard class; mutation self-tests pin job-level, wrong-step, and cross-suite cap leakage) — and invokes the real wrapper; every harness file exists on disk (a workflow pointing at a deleted script is a silent no-op). The path-gate is **EXECUTED, not merely mentioned**: the `grep -E` ERE is extracted from the workflow and run against each covered path (`claudesec-asset-dashboard.html`, both wrappers, the shared runner, the asset suite and its fixture, `scanner/lib/**`, the workflow itself) plus control paths that must NOT match — including the generated `claudesec-asset-dashboard-live.html`, which the `$` anchors correctly reject. Asserting only that the YAML mentions a path proves nothing, and a path-gated job that never runs reads green: the exact mode that left `npm-audit` dark ~7wk and the nightly DAST skipped ~42 nights (#394/#396/#397). Comment-stripped presence checks (OWASP CICD-SEC-1). **Two of those checks were LIVE bypasses until this PR, the same presence-is-not-attribution class.** Both measured green-while-defeated on the real file with PyYAML confirming the mutation took effect: (1) the top-level `CLAUDESEC_DASHBOARD_OFFLINE: "1"` entry deleted (`env: None`) with `echo "CLAUDESEC_DASHBOARD_OFFLINE: 1"` left in a `run: \|` → `18 passed`, reopening the #190 hang class at job level while the test named `test_offline_env_at_workflow_level` asserted nothing about the workflow level; (2) the `smoke` job's gate rewired to `needs.changes.outputs.markdown` (PyYAML: `{'smoke': "needs.changes.outputs.markdown == 'true'"}`) with the original expression echoed in a `run: \|` → `18 passed`. (2) is the worse direction and reads as health: an undeclared output is the empty string, so the gate is false on EVERY event and the browser smoke skips forever — indistinguishable from a normal path-gated skip. It is also the defect `test_ci_reachability` already fixed for `scanner-unit-tests` ("matched at the job's own DERIVED key column"), never applied to this sibling. Now: the env entry read via the shared `top_level_mapping`, and BOTH gate halves read from their owning job's block at that job's derived key column — the `changes` job must declare the `dashboard` output and the `smoke` job must carry exactly ONE job-level `if:` naming it, with `? if` failing closed. Both pinned as mutation self-tests | this PR |
| `scanner/tests/test_ci_guard_assertion_scoping.py` | **Meta-guard** — no `test_ci_*.py` guard makes a POSITIVE presence assertion against the RAW, whole-file text of the artifact it protects | AST scan (stdlib `ast`, not text) of every guard file: `assertIn(tok, raw)` / `assertRegex(raw, pat)` / `assertTrue(tok in raw)` where the haystack is a name bound directly to `Path.read_text()` is an INERT assertion — commenting the control out leaves the token in the file, so the guard reads green while the control is dead, which is worse than no guard (a reviewer takes the green as proof). Exempts the two non-inert shapes: NEGATIVE assertions (raw scanning for a FORBIDDEN token only over-reports — a false alarm, never a bypass) and LINE-ANCHORED regexes (`(?m)^\s*token`, which a `#`-commented copy cannot satisfy). Regression-pin: the detected set must EQUAL `KNOWN_RAW_PRESENCE_ASSERTIONS`, currently **empty** — a new offender fails AND a stale exemption fails once its site is fixed. Generalizes the two inert guards #383 found by hand (`provenance_verify` `npm audit signatures`, `docker_image_size_gate` `exit 1`) into a check that runs on all 40 guards and on every new one. Under-reports by design (never false-blocks). Mutation self-tests | this PR |
| `scanner/tests/test_ci_strip_before_match.py` | **Meta-guard** — a guard COMMENT-STRIPS before it MATCHES, including when the match is a BLOCK BOUNDARY and including inside its own helper functions | AST scan of every `test_ci_*.py` plus the shared `_ci_guard_util.py`. Two detectors, both generalized from a hand-found bypass in the 2026-08-07 stripper/haystack audit, each with a PoC on the real tool AND the consumer. **match-on-raw-param**: `conditional_body_from` comment-stripped the BODY it returned but searched for the block ANCHOR in raw text, so one line — `# was: if [ "$CRITS" -gt 0 ]; then exit 1; fi` — anchored the scan inside itself and returned ` exit 1; ` as the body; bash exited 0 on a CRITICAL finding while the guard behind the REQUIRED `Security Scan Gate` reported the merge block intact. **strip-after-extract**: `_strip_comments(_dashboard_block(text))` let a sibling service written `redis:  # cache sidecar` (two-space indent) slip past the block terminator, so the sibling's directives satisfied the dashboard's — reproduced on the real `docker-compose.yml` with all six directives deleted and `missing_directives` still `[]`. Stripper ALIASES are resolved to a fixed point (`active_text`, `_strip_comments`, …), which is what turned the 2 hand-found sites into 3 detected ones (measured on base `00b33ed`: `compose_dashboard_hardening:83`, `lychee_config:128`, `security_gate:53` — an earlier draft said 4); a file READER (`read_text`/`glob`) is excluded from detector B, the only two false positives it has had. Scope claim is deliberately narrow: it does NOT detect over-stripping in general — "a stripper must never remove a line containing the asserted token" is FALSE by design, since removing a `#`-commented copy or another job's `exit 1` is exactly what scoping is for — only the mechanizable ORDERING precondition. Regression-pin: detected set must EQUAL `KNOWN_STRIP_ORDER_EXCEPTIONS`, currently **empty**; an extractor whose boundaries ARE comments (a `# NET-005` banner) is the legitimate exception shape. Under-reports by design. Mutation self-tests on both real shapes | this PR |
| `scanner/tests/test_ci_drift_watch_not_silent.py` | `protection-drift-watch.yml` never degrades SILENTLY | when `REPO_ADMIN_TOKEN` is absent the workflow must ESCALATE, not just log: a step gated on `token_present == 'false'` must call `gh issue create/edit`, and the existing-issue lookup must be reachable in that same condition (else it opens a duplicate every run, which gets muted — silence again). Incident: Actions has NO `neutral` conclusion for a regular job (success/failure/cancelled/skipped only; the Docker exit-78 neutral was removed in 2019), so the original log-and-exit-0 branch reported **success** daily while the drift check had never once run since #251 — branch protection unmonitored with no signal (`actions/secrets` `total_count: 0` confirmed the absence). Also pins the `schedule:` trigger and forbids `pull_request(_target)` (a notifier must never become a required check — its header always said so, nothing enforced it). Comment-stripped, step-attributed scan; deliberately does NOT require the job to FAIL (daily-red notifier = fatigue, documented trade-off). Mutation self-tests including the REAL pre-fix workflow | #396 |
| `scanner/tests/test_ci_pr_trigger_scope.py` | The two REQUIRED workflows (`lint.yml` → `Lint`, `security-scan.yml` → `Security Scan Gate`) keep an UNSCOPED `pull_request:` trigger | no `branches:` / `branches-ignore:` and no workflow-level `paths:` / `paths-ignore:` under `pull_request:`. Two opposite failure directions of one root cause — a workflow-level trigger filter on a required check. `branches:` filters by the PR's BASE ref, so `branches: [main]` hid both required checks from stacked PRs entirely: PR #384 (base = a feature branch) got 3 checks with neither required context, the same branch retargeted to `main` (#385) got 28 — the change was unverifiable until its base merged. `paths-ignore:` is the #186 mode: the required check never reports for a PR that DOES target `main`, so protection blocks the merge forever. Not symmetric — removing `branches:` is strictly additive (PRs targeting `main` behave identically, so #186 cannot recur), adding `paths-ignore:` IS #186. Job-level gating with the `changes` job + an `always()` aggregator stays the sanctioned pattern. Scoped to the two required workflows only: `dast-baseline.yml` legitimately carries both filters and is out of scope. Block membership is by indentation under the `on:` → `pull_request:` key, so a sibling `push: branches:` cannot false-trip it and `pull_request_target:` is never matched; flow-style values on the key line are captured. Both the `pull_request:` key and each forbidden filter key are read bare OR quoted, and the explicit-key form fails closed — `"branches": [main]` silently restored the #384 loss past the bare-only regex. Mutation self-tests | #386, #393 |
| `scanner/tests/test_ci_dead_schedule_arm.py` | Path-gated jobs keep a REAL periodic escape hatch | for every workflow, IF any job `if:` gates on the `schedule` event THEN the workflow's `on:` must declare `schedule:` — direction is CONSISTENCY, so removing the trigger while leaving the arms trips it, and so does adding an arm to a workflow with no trigger. `lint.yml` had SEVEN such arms and no `schedule:` trigger (verified over 1118 runs: 654 pull_request + 464 push, zero schedule), so `npm-audit` had ZERO real executions for ~7 weeks / 117 main commits and `pip-audit` accumulated `setuptools` PYSEC-2026-3447 unnoticed until an unrelated PR touched a requirements file and ate the failure. A `skipped` job reads as green, so nothing alerted. The arm is detected by CO-OCCURRENCE of `github.event_name` and a quoted `schedule` token on one line rather than by enumerating comparison shapes — the first attempt enumerated `==`, the reversed form and `contains(...)`, and the `contains` pattern immediately failed on `fromJSON('["schedule",…]')` because `[^)]*` cannot span the inner `)`. `? schedule` fails closed. Cadence is NOT checked (no policy set). Mutation self-tests, including the real pre-fix `lint.yml` | #394 |
| `scanner/tests/test_ci_reachability.py` | A test that EXISTS is REACHED by a job that can FAIL — two directions: (A) every `scanner/tests/test_*.sh` is executed by a `run:` in `lint.yml`'s `scanner-unit-tests` job; (B) every workflow named by a `test_ci_*.py` guard is classified in-or-out of the `scanner` diff bucket | (A) the shell-test list is EXPLICIT and does not auto-discover, while `scanner-shell-coverage` globs `test_*.sh` in a loop that swallowed every non-zero rc — so **21 of 54** shell tests were run only by a step that could not fail, and gated nothing. Measured under real kcov v42 on Linux with a real SUT regression (`output.sh` `_score_to_grade` C boundary 70→75): `test_print_summary_score_to_grade.sh` exited 1 with exactly its `score 70 → C` assertion red while the step exited 0 and the REQUIRED `Lint` aggregator read success; the coverage floor does not compensate because a failing assertion still executes its lines. All 21 are now registered (the two dashboard ones behind a JOB-level `CLAUDESEC_DASHBOARD_OFFLINE`, asserted here, or they make live GitHub API calls and hang — #190; `test_aws_sso_tty.sh` via `pty_run.py`, since a piped stdin fails 7 of its 16 cases) and the loop now propagates rc≠0 while KEEPING rc=124 (the 30s cap) a warning. "Registered" means the value of a `run:` key, YAML-comment- and bash-comment-stripped — not a substring: `main` MENTIONED two of these tests in the kcov job's comments while executing neither, so a raw scan would have reported the opposite of the truth. Collector cross-checked against PyYAML over 38 jobs / 0 mismatches; an adversarial pass found `_BLOCK_SCALAR_RE` missed the valid `\|2-`/`>2-`/`\|2+` indicator orderings (false-alarm direction) and it now models the grammar. `RUNS_ELSEWHERE` exempts only the four tests needing another runner OS or headless Chrome, and each exemption is verified by LOCATING the owner's invoking step, so a `paths:` mention, a `name:` mention or an `echo` cannot pass for execution (the earlier `on:`-trigger-block subtraction is gone — a `paths:` entry is a sequence item and never an executed `run:` value). (B) `scanner-unit-tests` is the only job that runs pytest, hence the only job that runs these guards, and it is gated on the `scanner` bucket — which did not list `security-scan.yml`, so a PR touching only that file skipped all SEVEN guards pinning it, including `test_ci_security_gate_behaviour.py`, which EXECUTES the CRITICAL gate (verified by running the real `grep -E` against that one path: `scanner=false`). Bucket widened symmetrically with the `lint.yml` self-reference that exists for the same reason. Eleven further guarded workflows plus the two `.github/actions/**/action.yml` composite actions remain outside the bucket by cost decision (none reports a required context) and are ENUMERATED with reasons; the two tables must together equal the DERIVED set of guarded workflows, so a new one fails until classified rather than silently joining the gap. Mutation self-tests both halves, incl. commented-out step, `name:`-only mention, bash comment inside `run: \|`, renamed job and `? run` failing closed. **Independent adversarial review then defeated all three of the claims above and each hole is now closed and pinned:** (i) Direction B proved the bucket CONTAINS the right paths but never that the job READS it — rewiring `scanner-unit-tests` to `needs.changes.outputs.markdown` left the alternation byte-perfect, skipped every guard for a `security-scan.yml`-only PR, and read `823 passed`; the job gate is now matched at the job's own DERIVED key column (so a step-level `if:` cannot pass for it), an ABSENT `if:` stays green (an ungated job always runs — a CI-cost regression, not a coverage one), and `? if` fails closed. (ii) `RUNS_ELSEWHERE` asserted a REFERENCE, never a VERDICT: `continue-on-error: true` on the exempted asset-dashboard step read `823 passed`, and neither owner workflow is required so `test_ci_required_graph_not_disabled` does not reach them — the step running each exemption must now carry no `continue-on-error`/`if:` and its job no `continue-on-error`, with `MATRIX_INDIRECTION` enumerating the two `cross-os-checks.yml` entries reached through a matrix value so a NEW unlocatable exemption fails instead of opting out; that table now SELECTS the verification instead of waiving it (see the residual fixes below). (iii) rc=124 is not exclusively a timeout: nine shell tests end `exit "$TEST_FAILED"`, the COUNT of red assertions, and `test_output_functions.sh` runs 206 — executing the real branch at rc=124/elapsed=1 gave `::warning:: TIMED OUT` and a green step, so the carve-out is now conjoined with `elapsed >= 30` (`timeout 30` cannot kill sooner), keeping #431's genuine cap hits non-fatal while a 124-VALUED verdict routes to `::error::`. **All six residuals that review left OPEN are now CLOSED**, each reproduced on the real files at `47 passed` (or `2 failed, 45 passed` for the false alarm) before being fixed and re-run in isolation: (1) the `cross-os-checks.yml` matrix mention was satisfied by a value nothing consumes — rewriting `run: bash ${{ matrix.test }}` to `run: echo "skipping ${{ matrix.test }}"` left both `*_live.sh` tests running nowhere; ownership now LOCATES the step, and a matrix-reached test needs BOTH halves (a matrix key carrying the path AND a step invoking `${{ matrix.<key> }}` at a command position) and then gets the same `continue-on-error`/`if:` swallow checks as a directly-invoked one, ending the asymmetry where the two cross-os entries had none of the protection the two dashboard-control-smoke entries had — pinned by `test_a_consumer_that_only_interpolates_the_matrix_key_is_caught` and `test_a_matrix_reached_test_gets_the_swallow_checks_too`. (2) A bare path match counted `run: echo "TEMPORARILY DISABLED: bash scanner/tests/test_checks_helpers.sh"` as registration; the path must now sit at a COMMAND position (start of line, `;`, `&`, `\|`, `(`, `&&`, `\|\|`) after `bash`/`sh`/`./`, with `python3 … pty_run.py bash` admitted explicitly because that is the one launcher in use — requiring the interpreter alone was not enough, since the `echo` string contains the word `bash` followed by a space — pinned by `test_a_mention_inside_an_executed_command_is_not_registration` with the `pty_run.py` and `&&` spellings pinned in the other direction. (3) `executed_shell` tracked block-scalar state only for `run:`, so it walked into every other key's scalar body: a real step with `env: NOTE: \|` holding a `run:`-shaped line read as registration while PyYAML reported the executed shell as `true`; ANY key's block scalar is now consumed and discarded via `key_line` (so quoting the owner as `"env":` does not bypass it). (4) Composite actions are no longer `continue`d out of the derived set — they are keyed by PATH (both are named `action.yml`, so a basename key would collide them) and classified in `KNOWN_BUCKET_GAP`, so a NEW composite action lands in neither table and fails until decided (verified by planting `.github/actions/probe-thing/action.yml`: `2 failed`). (5) `run: \|  # comment` is valid YAML that PyYAML reads and the guard dropped, reporting a registered test missing — the header is now comment-stripped before the block-scalar match (#414: a guard broken by ordinary authoring gets weakened by its users, not repaired). (6) The disk glob is non-recursive and so is the kcov loop's, so `scanner/tests/unit/test_nested_thing.sh` ran nowhere AND was absent from the denominator; the invariant chosen is "no `test_*.sh` below `scanner/tests/`" rather than a recursive glob, because making only this guard recursive would demand registration for a file the kcov backstop still cannot see, and making both recursive would SILENTLY CHANGE WHICH TESTS CI RUNS. Residuals, documented not closed, both false-NEGATIVE direction: a heredoc inside a real `run: \|` is not modelled, so an invocation quoted in one still counts as registration (same limitation `strip_inline_comment_sh` documents); and the command-position test is not quote-aware, so `echo "DISABLED; bash scanner/tests/test_x.sh"` counts — strictly narrower than the bare-path matcher it replaced, and masking quoted spans would trade it for a worse false-ALARM class, since an apostrophe in ordinary prose would swallow the rest of the line **Round-2 independent adversarial review (post-merge) returned REQUEST-CHANGES with 3 HIGH / 2 MEDIUM / 1 LOW — all six future-edit reachable, none live — and all six are now closed and pinned:** **H1** `if` was a STEP swallow key but not a JOB one, though the job-level test's own docstring said "one level out, the same defect"; `if: false` on `cross-os-checks.yml`'s matrix job read `61 passed` with both `*_live.sh` exemptions running nowhere on the platform they exist for. It cannot simply join `_SWALLOW_JOB_KEYS` — `dashboard-control-smoke.yml` legitimately carries a job-level path gate — so the rule is about the EXPRESSION: a gate referencing `needs.`/`github.`/`inputs.`/`vars.`/`env.` is live, one referencing none is a constant, i.e. an off switch. Unclassifiable expressions are treated as LIVE, because a false alarm on a real gate is what gets a guard deleted (#414). **H2** `_matrix_keys_naming` and `step_blocks` were both whole-file, so the matrix entry and the step consuming it could sit in two unrelated jobs and still satisfy "both halves present" — measured at `61 passed` with the macOS entry parked in a second job. Both halves must now co-occur in ONE `job_block`. **H3** `is_run = name == "run"` had no column check, so a `run:` at ANY nesting depth counted as execution — six shapes, the sharpest needing no block scalar at all (`with:` carrying a `run:` input, where PyYAML shows step keys `['name','uses','with']` and NO `run` key, yet the test read as registered on the fast path). Closed two ways: `run:` is credited only at the step's own derived key column, and a block scalar whose OWNER `key_line` cannot read (a key containing a space, `:` or `#`, or the explicit `? key` form — `key_line`'s bare class is `[^\s:#]+`) is now REPORTED rather than walked into. **M1** `_keys_at` reads bare and quoted keys but not `? continue-on-error` / `: true` (green at step AND job level while PyYAML reported the key set) — now an `explicit_key_lines` tripwire; and `_enclosing_job_block` matched the step's FIRST LINE as a substring anywhere in the file, so a decoy job with a byte-identical `- name:` redirected the check to the wrong job (`top_level_jobs` read `['decoy','changes','smoke']`, the guard inspected `decoy`, PyYAML had `jobs.smoke.continue-on-error = True`) — it now matches the WHOLE block and fails closed on a non-unique match. **M2** `_bucket_key` used `path.parent.name`, the leaf directory only, reproducing the exact collision its own docstring claims to fix: `actions/aws/deploy/action.yml` and `actions/gcp/deploy/action.yml` both keyed to `.github/actions/deploy/action.yml`, one classification silently covering two actions while `_bucket_path` measured the bucket against a non-existent path. Keyed by every level from the `actions` component down — anchored on the component, not on `REPO_ROOT`, because the self-tests swap `ACTION_DIR` to a tempdir. **L1** the false-ALARM class was broader than the docstring's "wrappers" framing: quoted `run:` values, dash-option runs and brace groups are all really executed and were rejected. Now accepted; `do`/`then`/`else`/`in` deliberately NOT added because the matcher is not quote-aware and admitting keywords would let `echo "do bash x.sh"` count — over-crediting is the dangerous direction. `bash -o pipefail x.sh` (an option taking a value) stays a residual for the same reason: `bash -c "echo bash x.sh"` is indistinguishable to a line matcher. The review flagged its own UNVERIFIED PREMISE, which is recorded here rather than hidden: PyYAML was the oracle for "what the runner sees", and Actions parses with its own .NET implementation, so for the exotic key spellings "PyYAML accepts it" does not prove Actions loads the file. `actionlint` objects to some of them but is a manual pre-PR step, not a CI gate here, so it would not block a merge; and H1, H2 and the `with:`-nested H3 variant are unambiguously valid Actions YAML and do not depend on the premise at all. | this PR |
| `scanner/tests/test_ci_guard_self_verify.py` | The CI-config guards RUN on the files they guard — `ci-guards` AND `renderer-canary` each exist, are gated on a `ci_config` bucket that COVERS every workflow, composite action, installed template and every guard-read DATA file — the latter DERIVED by AST census, not listed — and are wired into `lint-gate.needs` | `test_ci_*.py` reached CI through exactly one job, `scanner-unit-tests`, gated on the `scanner` bucket — which also gates `scanner-shell-coverage` (kcov, minutes), so admitting `.github/**` there would run the whole scanner set on every Dependabot action bump, the cost #180/#181 path-gates to avoid. Incident: Dependabot #460 bumped `github/codeql-action` in `.github/workflows/dast-full-scan.yml` only and left `templates/codeql.yml` three lines behind; NEITHER path matched `scanner`, so `scanner-unit-tests` reported `skipped` and `test_ci_template_pin_policy.py` — the only freshness mechanism `templates/` has, since Dependabot never scans an arbitrary directory — could not run on the PR that broke it (reproduced locally: bump the workflow alone → `2 failed, 15 passed`, naming `templates/codeql.yml` lines 45/51/54; restore → `17 passed`). Its successor #462 DID fail that guard, but only because the grouped bump also touched `lint.yml`, which IS in `scanner` — the catch was an accident of PR composition. Same class as the `pip-audit` drift of #392 and the seven dark weeks of `npm-audit` (#394): a job that does not run reads exactly like a job that found nothing. Fix is a SECOND, cheap job rather than a wider expensive bucket — measured at 874 tests / 3.6s in a venv with ZERO third-party packages, so `ci-guards` needs a checkout and a Python and no `pip install`, and admitting a path costs ~20s. Coverage is DERIVED (`workflow_and_action_files()` + `installed_workflow_templates()` off `scripts/setup.sh`), so a new workflow, a new `.github/actions/<name>/action.yml` or a third installed template is covered the day it lands with no table to rot; matching uses the REAL regex against the real path the way the job's `grep -E` does, so an equivalent rewrite of the alternation stays green. The bucket is deliberately BROADER than the derived half (it also carries `package.json`, `lighthouserc.json`, `bin/`, `.claude/skills/`) and that surplus is NOT asserted, because a mentioned-by-basename proxy over the whole repo pulls in `LICENSE`, `README.md` and a dozen `docs/` files no guard reads (measured: 140 matched, 52 outside `scanner`, mostly prose). Chief vacuity hazard is pinned first: `needs.<job>.outputs.<name>` for an UNDECLARED name is the empty string, so a missing `ci_config` entry in `changes.outputs` would make the `if:` false on every event and the job `skipped` forever. **Found while building it:** the first draft used `working-directory: scanner/tests`, and `test_ci_required_graph_not_disabled` rejected it — `working-directory` is RUNNER-consumed and `unittest discover` exits 0 on "Ran 0 tests", so a relocated cwd would have been a silent vacuous pass; the `cd` moved into the body behind a guard-file count and a `^Ran [1-9]` check, both verified by executing the step body (correct cwd → 874 OK; wrong cwd → exit 1; files present but 0 tests → exit 1; no guard files → exit 1). Deliberately does NOT re-assert that `ci-guards` can fail — it is in `lint-gate.needs`, so `test_ci_required_graph_not_disabled` already owns that. Mutation self-tests: `templates/` and `.github/` dropped from the bucket independently, output undeclared, job dropped from the aggregator, gate rewired to another bucket, invocation replaced and commented out, job renamed failing closed, plus a commented-decoy bucket. **`renderer-canary` (added in the PR below) is pinned by the same checks plus four of its own.** It exists because the three classes that adjudicate a Markdown reduction against `markdown-it-py` — rather than against the reduction itself, which agrees with itself — SKIP everywhere they could otherwise run: `ci-guards` installs nothing, and `scanner-unit-tests` has the package but is gated on `scanner`, which the catalog does not match. So a catalog-only PR, the exact shape that would introduce a residual, got a job but not the check; measured, a stray unmatched backtick plus a comment opener above `## Catalog` left a reader seeing ZERO of 70 guard rows with 68 guard tests green. A THIRD job rather than a `pip install` in `ci-guards`, because that job's admissibility on a broad bucket rests on needing none — a property documented in three places and asserted by NONE, so breaking it would turn nothing red and silently falsify all three. Cost measured before choosing (on 4.0.0, the pin at the time): the oracle installs in 1s pulling one dependency (`mdurl`), and the three classes run in a few hundred ms (164-317ms across three machines — hardware, not a claim to reproduce exactly), so the job is ~20s — the same order as `ci-guards`, and NOT the `scanner` bucket, which fires kcov (minutes). Its own four pins are the ways it could go quiet: the oracle install (without it every class SKIPS and the job reports success having adjudicated nothing), a skip check (`unittest` counts a skipped class in `Ran N tests` and exits 0, so the count check alone would let a skip read as a pass), each class named individually (each skips in every other job, so dropping one leaves it running nowhere), and a PER-CLASS test floor. The last was added after a review defeated the first version's single aggregate `Ran [1-9]`: renaming ONE class's test methods — an ordinary refactor, not a weakening — left the other two carrying the count, so the job printed `Ran 5 tests / OK` and exited 0 with the residual payload live and a reader seeing 0 of 70 rows. Its gate is asserted to be `ci_config` and not merely present, because gating it on `scanner` would work and would silently reintroduce the kcov cost the split exists to avoid. Six failure directions executed against the real step body ON CI'S PINNED PYTHON 3.11: missing package, wrong version, a class that SKIPS, a class emptied of ALL its test methods, a class whose ONE ADJUDICATING METHOD is parked while its synthetic-fixture siblings remain, and the measured residual payload — each exit 1; the clean tree exits 0. The python version matters and a review caught it: on 3.13 an empty class makes `unittest` itself exit 5 (`NO TESTS RAN`), so the job's own `^Ran [1-9]` check is never consulted and a local green proves nothing about CI. The per-METHOD floor exists because a per-class COUNT floor was defeated the same way one level down — parking the single method that reads the real catalog left two synthetic-fixture tests, `Ran 3 tests / OK`, exit 0, with a reader seeing 0 of 70 rows. **The pin reads EXECUTED SHELL, via `test_ci_reachability.executed_shell`.** Two rounds got there. The first version used `re.search` over the raw block and a review parked the step in `#` comments — no problems reported, 1230 guards green. The second appended `strip_comment_lines()` over the whole step block, which closed comment-parking and left `env:` parking wide open: every command moved into an `env:` block scalar with `run: echo`, and the pin again reported nothing at 1232 green. `executed_shell`'s docstring documents that exact vector, found one guard over — writing a third extractor instead of importing the one that already knew was the mistake, twice. and the gate is matched on the full `needs.changes.outputs.ci_config == 'true'` rather than the bare bucket name, after three rewirings (inverted, ANDed with the kcov bucket, surviving only in a comment) each passed the substring form | this PR |
| `scanner/tests/test_ci_guard_util.py` | The MUTATION HELPERS every other guard's fixtures route through — `apply_mutation` (the edit must land and must change bytes), `apply_regex_mutation` (a miss is an error, not a silent first-wins), `apply_live_mutation` (the edit must land on a LIVE line), and the two comment strippers | **This file was renamed INTO the pattern, and that rename is the guard.** It was `test__ci_guard_util.py` — two underscores, mirroring the helper module's name — which does not match the runner's `test_ci_*.py`, so the `ci-guards` job never ran it. Measured: replacing `apply_live_mutation`'s body with `return apply_mutation(...)`, deleting the entire liveness check that 71 guard files' fixtures depend on, left `ci-guards` publishing `ran=1285` with a clean verdict and all 74 meta-guard tests green; only this file went red, from outside the job. The defeat was still caught — `scanner/tests/_ci_guard_util.py` matches the `scanner` bucket, so `scanner-unit-tests` runs pytest over it — but that makes the guard suite's own foundation depend on a DIFFERENT job in a DIFFERENT path bucket, whose pytest verdict is itself reconstructed by a re-raise step because the run step is `continue-on-error` by design. One character of filename was the whole gap; renaming it closes the class rather than adding a second discovery rule to the runner, and subjects the file to the inventory, catalog-sync and assertion-scoping meta-guards it had been exempt from. Contributes 174 tests, taking the job from 1285 to 1459 | this PR |
| `scanner/tests/test_ci_requirements_pinned.py` | Every requirement in every ROOT `requirements*.txt` keeps an exact `==` pin, and every manifest a workflow installs is one this guard reads | direction is PIN, not floor: `>=`, `~=`, `<=`, `!=`, a bare name, a `${VAR}` version, a PEP 508 direct reference and `-r`/`-c`/`-e` indirection all trip it, while changing a pinned version stays green (that reviewable diff is the point). Incident, measured on `GET /dependency-graph/compare` (2026-08-07) — the two manifests were blind to DIFFERENT degrees, and conflating them was the first draft's error: `requirements-scripts.txt` (unconstrained) recorded `version: ""`, nothing to match, and its history proves the effect (two commits ever, never touched by Dependabot); `requirements-ci.txt` (`>=`) recorded the RANGE `Pillow >= 12.3.0` and Dependabot DID bump it (#141/#236/#272/#321) — not blind, weaker, though the SBOM purl stayed versionless (ten of eleven pypi entries, vs `pkg:pypi/pyyaml@6.0.3`). The shared reason is unreviewed CI input: a floating range resolves at job time, and `pip-audit` is path-gated on `requirements.*\.txt` so drift is not audited AT THE MOMENT IT HAPPENS — it waits for the weekly `schedule:` arm added in #394. Five bypasses were found by adversarial review of the first version and each is now a `test_bypass_*` PoC: a prose comment ending in `\` absorbed the next line and deleted a live `pytest>=9.1.1` from the scan (pip's `join_lines` exempts comments; the shared `join_continuations` does not, so this guard carries its own), base64 `==` padding in a direct reference, `--extra-index-url …?t=YQ==`, a VCS ref, and `pytest==${VAR}`. Options are judged against an enumerated SAFE set (`--require-hashes`, `--only-binary`, …) so an unknown option is REPORTED, never accepted. Known limits with direction: `--require-hashes` and direct references are REJECTED though stronger than `==` (false positive — extend the guard first if adopted); discovery is ROOT-ONLY (bounded false negative — a repo-wide `rglob` red-lit dev machines on untracked `build/`/`scratch/` dirs and `git ls-files` is barred by the no-subprocess rule, so the gap that mattered is closed directly by cross-checking every `-r <path>` in `.github/workflows/**`). Manifest set asserted as an EQUALITY, so a new root manifest fails until listed | #398 |
| `scanner/tests/test_ci_template_pin_policy.py` | The workflow templates ClaudeSec INSTALLS into other repositories are SHA-pinned to the refs this repo runs; the ones it only illustrates say they are not | codifies the pin policy #415 left open as "a PRODUCT decision". The two halves of `templates/` are different artifacts: `scripts/setup.sh` copies `codeql.yml` and `dependency-review.yml` straight into a user's `.github/workflows/`, where a mutable tag is a supply-chain exposure WE created (OWASP CICD-SEC-3; a tag is repointable — `tj-actions/changed-files`, 2025), so those are 40-hex pinned; `prowler.yml`/`sbom.yml`/`scorecard.yml`/`security-scan-suite.yml` are copy-me examples and stay tag-pinned with a note telling the reader to pin before adopting. The split is about who can keep a pin FRESH, not aesthetics: Dependabot's `github-actions` ecosystem scans `.github/workflows/` and never an arbitrary directory, and the repo proved the consequence — the templates carried a hand-written `actions/checkout@b4ffde65 # v4.1.1` while this repo moved to `# v7.0.1`, **three major versions of silent rot, shipped to every `setup.sh` user**. So installed pins must MATCH ours (`test_installed_template_pins_match_ours`), which makes our own Dependabot the upstream freshness signal and the user's Dependabot (via the installed `templates/dependabot.yml`) the downstream one; no pin depends on a human remembering. Example templates get no pin they cannot keep — those actions are not run here, so there is no ref to mirror and a SHA would rot exactly as the checkout pin did. The INSTALLED SET IS DERIVED from `setup.sh`'s `cp` lines (comment-stripped, continuations joined), so a third installed template is covered the day it lands (#407/#413's generalisation lesson) and an installer this guard can no longer parse fails a vacuity canary instead of scanning an empty set. Mutation self-tests: a tag reintroduced, a quoted key, a quoted VALUE, `? uses` failing closed, drift from our ref, the note reworded away, a new/commented-out/line-wrapped `cp`, plus two no-false-alarm directions (a ref in a comment; an action we do not run). **Found while building it:** `test_ci_gate_topology`'s SHA-pin matcher could not see a QUOTED VALUE — `uses: "actions/checkout@main"` in the real `lint.yml` left that guard at **15 passed** with a mutable branch ref in a required workflow. The matcher now lives once, in `_ci_guard_util.uses_refs` | this PR |

| `scanner/tests/test_ci_security_gate_behaviour.py` | The `Security Scan Gate` severity block actually FAILS on a CRITICAL — proven by RUNNING it | direction is BEHAVIOUR, not presence: reformatting or reordering the gate stays green, deleting it or making it unreachable AT THE SHELL LEVEL trips it. Replaces a line scanner that was defeated three times running (1 shape, then 4, then 6 — quoted string, heredoc body, multi-line YAML scalar, space-indented heredoc terminator, two heredocs on a line, split/non-word delimiters, plus the shell reachability shapes `if false; then`, an unreachable `elif` and `case … never) exit 1`, which no text matcher reaches at all). ADR-001 §5: a third patch to an enumeration is a redesign signal. Executing collapses the whole class — either the process exits non-zero on a CRITICAL or it does not. **Execution safety is the load-bearing part**: a first prototype used a greedy regex, captured the rest of the file and really did start `python3 -m http.server 8080` and `npx lighthouse` on a developer's machine. Three fail-closed guardrails: indentation-bounded extraction, a `_MAX_BLOCK_LINES` ceiling, and an `_ALLOWED_COMMANDS` allowlist that ABORTS before running anything unrecognised (a legitimate new command fails the test and demands a reviewed one-line update). The allowlist's statement splitter is QUOTE-AWARE — a naive split cut inside the gate's own `grep -ci '✗.*critical\|CRITICAL.*Fail'` and invented two phantom commands, the ERE-pipe class this repo has hit before. **WORKFLOW-level disables are a separate concern and each needed its own check**: executing the `run:` body cannot see the step's `if:` or `continue-on-error:` keys, so either one left the suite green while the step never ran (or its `exit 1` was discarded by the runner). `continue-on-error` had ZERO enforcement anywhere in the repo and is already used in three workflows, so adding it to the gate would read as routine. Both are now asserted on the step mapping; job-level `if:` stays allowed (`scan` is legitimately path-gated and the gate treats `skipped` as passing). **Extraction is step-SCOPED twice over**, after review showed the first version was not: `- name:` matched by substring and first-wins, so a preceding `… (advisory preview)` step shadowed the real gate; and the `run:` key was found by scanning FORWARD from the step, so `run: |-` — semantically identical, a one-character edit — walked out of the step into the `lighthouse` job and the suite really did execute `python3 -m http.server 8080` and `npx lighthouse`. Now: exact name equality, duplicates REFUSED rather than guessed, `run:` taken from inside the step block, and only a literal `|`/`|-`/`|+` scalar accepted (folded `>` changes shell meaning → fails closed). The allowlist is a PRECONDITION of `run_gate`, not a separate assertion — it previously stopped nothing, and under `unittest`'s alphabetical order the execution test ran first. The fixture is pinned to `scanner/lib/output.sh`'s real `✗ FAIL … (CRITICAL)` shape, so the gate's grep and the emitter cannot drift apart silently. Mutation self-tests cover five shell disable-shapes and two workflow-level ones, each with a no-op guard, plus ALL THREE directions: a CRITICAL must fail, a clean scan must pass, and a HIGH must WARN and still exit 0 (#206 policy — only CRITICAL blocks a merge). The HIGH direction was the one thing the older text guard uniquely covered, so moving it here is what let `test_ci_security_gate.conditional_body_from` be deleted outright (#406) and cleared the last `KNOWN_STRIP_ORDER_EXCEPTIONS` entry. It carries its own mutation self-test in the OPPOSITE direction to every other case — the mutant makes the gate MORE aggressive (blocking on HIGH), because an assertion that only ever sees a passing gate cannot be shown to fail | this PR |
| `scanner/tests/test_ci_gitleaks_ruleset.py` | `.gitleaks.toml` keeps gitleaks' BUILT-IN ruleset enabled | `[extend] useDefault = true` asserted EXACTLY true (boolean control, not a floor), the custom rule count as a FLOOR plus three required rule ids, **every `[allowlist] paths` entry anchored** (`^` or `(^|/)`), and `lint.yml` still passing `--config .gitleaks.toml` (comment-stripped, since the workflow's own comments name the flag). The anchoring half lands with the ruleset half because it is the same defect's other end: gitleaks substring-matches allowlist paths, so `docs/` also exempted `internal-docs/` and `prodocs/`, `templates/` also exempted `scanner/templates/`, and `README\.md` matched `myREADME.md` mid-string — all verified by planting a real-shaped GitHub PAT. Harmless while the default rules were off (nothing was detected to suppress) and load-bearing the instant they came back, so shipping one without the other would have traded a scanner with no rules for a scanner with blind spots. The four directory-wide exemptions (`docs/`, `templates/`, `scanner/tests/`, `README.md`) are replaced by the three FILES that actually carry example credentials — removing the trees costs exactly 5 findings, all in those three files, and `templates/`/`README.md` carried none at all. Defining `[[rules]]` WITHOUT `[extend]` makes gitleaks use only those rules and drop its ~170 built-in ones, which is the state this config shipped in: measured 2026-08-26 with `gitleaks dir` 8.30.1, an AWS access key, a GitHub PAT and an OPENSSH private key were each detected by the default rules and MISSED with this config, while `Run gitleaks` reported green. Restoring the defaults added ZERO findings on the tracked tree, so nothing was being suppressed for a reason. Parsed with stdlib `tomllib` rather than regex — deliberate, because the config's own comment block explains the incident and names `useDefault`, so a text matcher would be satisfied by the explanation of why it matters. Mutation self-tests: the pre-fix shape (rules, no `[extend]`), a `#`-commented `[extend]` block, `useDefault = false`, and deleted custom rules. **Also pins the SCAN ROOT**, because anchoring the allowlist made it load-bearing: gitleaks joins the scan root onto every reported path, so `^`-anchored entries only match when that root is relative. Measured 2026-08-26 against a `git archive HEAD` export with the identical config, `gitleaks dir .` → 0 findings and `gitleaks dir /tmp/...` → 5 — the three files the allowlist names on purpose. That direction fails LOUD rather than silently un-suppressing, the opposite of the ruleset defect, but it still costs a red required-adjacent job and the coupling is invisible from either file alone. Both halves asserted, since either is vacuous alone: a root must EXIST (deleting the command leaves nothing non-relative to report) and it must be relative. Extraction is comment-stripped in BOTH forms — `lint.yml`'s prose names the subcommand, and the line lives in a `run:` block where bash opens a comment after a metacharacter with no preceding space — and uses `finditer`, so a bad root added ALONGSIDE the compliant one is not shadowed by the first match passing. Four more mutation self-tests: `$GITHUB_WORKSPACE` as the realistic regression, a second absolute invocation, and the two comment-evasion shapes; plus `test_detector_sees_the_real_invocation` as the anti-tautology canary, without which an extractor returning `[]` for everything would pass every case and the clean half of both `assert_disables` calls (verified by mutating the guard itself: extractor→`[]` gives 4 failures, judge→`[]` gives 2) | this PR |
| `scanner/tests/test_ci_required_graph_not_disabled.py` | NO job in a REQUIRED check's dependency graph can be neutered by a runner-consumed key | #404 proved the severity gate by EXECUTING it, which closes the shell-level class completely — but execution is blind to keys the RUNNER consumes, and #404 asserted those for exactly ONE step. The 2026-08-08 audit measured the rest: required contexts `["Lint","Security Scan Gate"]`, `lint-gate` 15 dependencies + itself, `security-scan-gate` 3 + itself — **20 jobs, of which 1 step was protected**. Every one concludes `success` from a single job-level `continue-on-error: true`, and BOTH aggregators accept `success`/`skipped` from every dependency. Reproduced on the real files: `security-scan-gate` + job-level `continue-on-error` makes the required check itself conclude success regardless of its own `sys.exit(1)`, while `test_gate_runs_always`, `test_gate_aggregates_required_needs` and `test_gate_passset_not_loosened` ALL stay green (they inspect `if: always()`, the `needs:` list and the pass-set string — none of which the mutation touches); `dependency-review` + job/step `continue-on-error` or step `if: false` lets a HIGH/CRITICAL advisory or a GPL/AGPL violation stop blocking while `test_ci_gate_topology` and `test_ci_required_jobs_exist` both stay green. **Measured end-to-end**: on a mutated real `security-scan.yml`, the four pre-existing gate guards (63 tests) ALL PASSED and this one failed. Generalisation is the point — guarding the three sites the audit named would leave 17 jobs of the same class open, so it walks the graph from the codified `DESIRED_CONTEXTS` and covers jobs added later too. `continue-on-error` is forbidden at job AND step level (for a gating job there is no legitimate use — the key exists to make failure not count); legitimate steps are ALLOWLISTED by `(workflow, job, step)`, currently one (Codecov upload, whose coverage FLOOR is separately and blockingly enforced). Step-level `if:` is ALSO forbidden unless it is bare `always()` or allowlisted (2 entries). The first version of this guard excluded that key, arguing conditional steps are ordinary — an argument sized against every workflow in the repo rather than the graph, which holds 105 steps of which exactly SEVEN carry an `if:` (five bare `always()`). The gap was real and measured: step `continue-on-error` on `Run gitleaks` FAILED this guard while step `if: false` on the SAME step passed it 14/14, because a job whose only failing step is skipped concludes `success` by DEFAULT — no job-level key needed. Direction is an ALLOWLIST of legitimate conditions, never a blocklist of disable shapes: enumerating ways to spell "false" is what got defeated three times in #402/#404, so a mutation test pins six conditions that are not literally `false` (`${{ 1 == 2 }}`, `github.event_name == 'never'`, `always() && false`, ...) and must still be caught. `always()` is exempt by MEANING — it forces the step to run — and only in its bare form. Fails CLOSED on an unresolvable graph, with `test_graph_is_populated` as the vacuity canary. Mutation self-tests cover job-level on both required checks and on a dependency, step-level, the quoted `"continue-on-error":` spelling, the `? continue-on-error` explicit-key form, a dedented `steps:` list, and both no-false-alarm directions.  **Extended 2026-08-10 — a second runner-consumed class, REDIRECT.** The audit rule this guard's own retrospective added ("list the text an executed proof cannot see") found `working-directory:` and `shell:`, which do not SKIP a step — they let it run, report success, and check something else. Proven on the real `security-scan.yml`: one line, `working-directory: docs` on the `Check for critical/high failures` step, left the ENTIRE suite green (**1945 passed**) while the required `Security Scan Gate` stopped blocking a CRITICAL. The mechanism is arithmetic: the gate greps `scan-output.txt` relative to cwd, `grep` on a missing file is swallowed by `|| true`, `CRITS` becomes empty, and `[ "" -gt 0 ]` errors — but a failing `[` is a CONDITION, which `bash -e` deliberately does not treat as fatal, so the `exit 1` never runs and the step exits 0 (verified by execution: cwd=root → `Critical: 1` → exit 1; cwd=docs → an EMPTY `Critical:` count → exit 0). `shell: cat {0}` is strictly worse — it prints the script instead of running it. #404's executed proof is blind to both by construction: it runs the `run:` body in the test's own cwd under its own interpreter. Covered at step level, at job level, and at WORKFLOW level via `defaults.run.*` (one top-level block redirects every job in the file, and neither a job scan nor a step scan looks at column 0), in bare, quoted and `? explicit` spellings. Population counted inside the graph rather than across the repo — the rule #407 itself got wrong: of 105 steps and 20 jobs, `working-directory` 0, `shell` 0, `defaults` 0, so `ALLOWED_STEP_REDIRECT` ships EMPTY. After the fix the same mutation produces 9 failures. That dedent case caught a real bug in this guard's own extractor while it was being written — a block sequence may legally sit at its parent key's indent, and the first `_steps_of` broke on `indent <= job_col`, reporting clean on a workflow whose steps it had never looked at. **Extended 2026-08-11 — the extractor's own blind spot.** Its step-item collector ended a block at any non-blank line at or left of the dash column, and a `#` comment matches that while YAML does not: a comment at the `scan` job's key column (at the job's END — placement decides, at the START it truncates `steps:` away and reads as caught) left `jobs.scan.continue-on-error = True` live per PyYAML with this guard plus the behavioural one at **61 passed**, and the same shape at a step's dash column did it one level in. Fixed by the shared `block_ends_at`, which then exposed that FIVE `min(indent)` key-column derivations existed — including one inline in `graph_violations` — all of which inherit the hazard the moment comments live inside a block: a column-2 divider comment dragged `job_col` to 2 so `_declares(block, 2, 'continue-on-error')` looked a level out from the key. Now `key_column`. Three mutation tests, one of them a no-false-alarm direction (a bare comment is not a disable, and a shallow one must not blind the step scan — on `main` it produced `7 failed`, so that half is a false alarm rather than a bypass) | this PR |
| `scanner/tests/test_ci_nginx_security_headers.py` | Every dashboard-serving nginx location emits the full security header set | The three site-isolation headers (`Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`) plus the five pre-existing baseline headers, each asserted with its EXACT value — ZAP reports a present-but-wrong value as "Missing or Invalid", so `cross-origin` vs `same-origin` is a difference and not a spelling — and each required to carry `always`, without which nginx omits it on 4xx/5xx and a 404 page ships unisolated. **The structural assertion is the point:** nginx REPLACES the inherited `add_header` set for any location that declares one of its own, so ANY location with its own `add_header` must also `include /etc/nginx/security-headers.conf`. That is the rule the incident broke — the 2026-08-26 nightly ZAP full scan (the first to really run, after #497) reported rule 90004 CORP-missing on NINE URLs, because three locations had a per-location Cache-Control and therefore had to restate all five security headers, and `location ^~ /.claudesec-assets/` restated only two. Invisible in review by construction: the header IS in the file, so "do we set CORP?" reads yes while the per-location answer is no. The rule binds locations added LATER, not the four that exist today, and a no-false-alarm direction pins that a location with NO `add_header` of its own is NOT flagged (it inherits the server set; a guard demanding the include everywhere would push authors to add `add_header` lines to silence it). Locations are brace-COUNTED, not regex-matched — a non-counting pattern ends the body at the first `}` and reads the tail as belonging to nobody — with `test_parser_finds_the_locations` as the vacuity canary. Also pins that `Dockerfile.nginx` COPYs the file to the exact path `default.conf` includes (different files, and a mismatch means nginx does not start), that CSP is NOT set as an nginx header (it is the per-request `<meta>` tag whose nonce `sub_filter` substitutes into the body; a header copy could not carry the same nonce and both policies apply, so the pair would block the page's own script), that `nginx/` is in the `docker` path-gate bucket (measured 2026-08-27: it was in NO bucket, so an nginx-only PR skipped the very smoke test that verifies it), and that the over-the-wire assertion survives in `lint.yml` — this guard reads config, and only a request proves what is sent. Mutation self-tests: the include dropped from the assets location on the REAL config, a `#`-commented include, a newly added location, a wrong header value, and the two no-false-alarm directions | this PR |
| `scanner/tests/test_ci_dast_freshness_watch.py` | `dast-freshness-watch.yml` keeps watching whether the nightly DAST scan RUNS AT ALL | #497 closed the SKIP half of the #399 incident (the scan was gated on `DAST_TARGET_URL`; unset, 42 consecutive nights reported a clean `skipped`) by removing the gate — the nightly now scans this repo's own container, so it cannot skip — and correctly removed `coverage-notice` with it, since a notice about a missing variable would report "not running" on every night the scan ran fine. It left the STOP half open, which is strictly quieter: a schedule that never fires produces **no run at all**, so nothing is skipped, nothing is red, the history simply ends, and an Actions list sorted by recency still shows the last green run. Five ways it happens, none hypothetical: GitHub disables every `schedule:` after 60 days of repo inactivity; `gh workflow disable`; best-effort cron delivery (a ~10h delay is on record — run 33070461602, 2026-08-27 12:08 UTC for an 02:00 cron); a rename or default-branch change; or runs that fire and all FAIL. The guard pins five properties, each the difference between a liveness check and a decorative one. **(0) The granted scopes cover the calls** — `listWorkflowRuns` is an Actions-API read and GitHub's rule is *"If you specify the access for any of these permissions, all of those that are not specified are set to `none`"*, so the first draft's `contents: read` + `issues: write` meant `actions: none` and **every run — cron, push and dispatch — would have 403'd on its first API call** and taken the `setFailed` path, reporting "freshness UNKNOWN" forever without ever reaching the issue logic. It shipped that way and nothing in the repo caught it: no other workflow here reads the Actions API, `actionlint` validates permission-key SYNTAX not scope-vs-call sufficiency, and the mocked-API harness used as evidence cannot enforce real permissions by construction — a standing reminder that "verified by execution" bounds itself by what the mock knows. Read as direct CHILDREN of the single top-level `permissions:` key. **(1) Triggers** — `schedule:` (a watcher that only runs on demand watches nothing) AND `push:`, which is not redundant: a watcher whose only automatic trigger is cron shares the exact failure mode it exists to catch, because the inactivity shutdown and a repo-wide Actions disable take out EVERY schedule including the watcher's; `push` to `main` is the one path that survives them and is also when a human is present to be told. `pull_request(_target)` forbidden (a notifier must never become a required check). **(2) Scope** — the Actions query must filter `event: 'schedule'` and `status: 'success'`: counting a `workflow_dispatch` run lets a hand-pressed button mask a dead cron ("someone was present" is not "the schedule is alive", the same looks-covered-is-not shape in a new place), and dropping the success filter makes an all-red streak read as coverage. **(3) Escalation + self-healing + loud-on-unknown** — must `issues.create/update` (a `core.info` nobody reads is how `protection-drift-watch.yml` ran green for weeks, #396), must `state: 'closed'` when fresh again (a notice that never retracts gets muted, and a muted notifier is silence again), and must `core.setFailed` when the API read throws, because "I could not check" must never conclude the same as "I checked and it is fine". **(4) Coupling** — `WATCHED_WORKFLOW` must name a file that EXISTS and that declares `schedule:` + `cron:`; watching a cron-less or renamed workflow alarms forever, and a permanently-red notifier is indistinguishable from a broken one by the second week. `MAX_AGE_HOURS` is bounded `> 24` and `<= 72` — not taste: the cron period is 24h and delivery is best-effort, so a threshold at or below the period trips on ordinary jitter (the ~10h delay would have), while above 72h three whole nights of zero DAST pass unreported. Changing the nightly cadence therefore has to change this constant in the same PR. Deliberately does NOT require the job to FAIL when stale (repo notifier convention #298/#396 — Actions has no `neutral`, and daily red is fatigue) and does NOT re-assert SHA pinning (`test_ci_gate_topology` covers every `uses:`). Comment-stripped in BOTH syntaxes the file uses, YAML `#` and JavaScript `//` inside the `script:` block scalar, because the sixty-line header explains at length what the script must do — the inert-guard class in its most inviting form. **The first version was a whole-file substring scan and independent adversarial review defeated it FOUR ways at `21 passed`, all one defect — presence proves a token exists, never that it belongs to the call that runs.** So the fix is structural rather than four more patterns (ADR-001 §5), and every count is asserted EXACTLY so a second copy cannot shadow the first, the discipline #497 used on its own `target:`. The four: (i) the `else { issues.create(...) }` branch — the FIRST-EVER alarm, taken whenever the notice does not yet exist — replaced by a warning, satisfied by the three `issues.update(` calls still present; (ii) the `catch` downgraded to `core.warning` + `runs = []` so an API error reads as "never ran", with a dead `if (false) { core.setFailed(...) }` planted to satisfy the presence check; (iii) `issues: write` moved from `permissions:` into the step's `env:` (byte-identical line, grants nothing — the same bypass `test_ci_npm_publish` had already found once with `packages: write`); (iv) a fully-filtered decoy `listWorkflowRuns` in front of the real, UNFILTERED query whose result becomes `runs`. Now: exactly one `listWorkflowRuns` and both filters asserted INSIDE its argument object; exactly one `issues.create`; `state: 'closed'` required inside an `issues.update` argument; exactly one `core.setFailed`, required to be inside a `catch` body. Spans come from a length-preserving mask that blanks JS literals for brace matching and comments for content matching in ONE walk, so a `//` inside a URL string is not read as a comment (the direction that silently blanks live code) — verified by a no-false-alarm test. Mutation self-tests, all against the REAL file and each additionally proven on disk to turn the suite red: schedule dropped, `push` dropped (the subtle one — the watcher still works every night and stops only on the day it is needed), `pull_request` added, each query filter dropped, the close branch `//`-commented, job-level `continue-on-error`, a `#`-commented `state: 'closed'` planted in the header with the real one deleted, plus the four bypasses above and `actions: read` removed | this PR |
| `scanner/tests/test_ci_template_keys_arity.py` | `_TEMPLATE_KEYS`, its production caller's argument count, and the template's `{{KEY}}` placeholders stay in sync | `_build_replacements(*values)` maps positional values onto `_TEMPLATE_KEYS` by `zip`, and **`zip` truncates to the shorter side**. Truncation is that helper's TESTED contract (`test_fewer_values_truncates_result` pins partial application), so `strict=True` is not available as a fix and the coupling has to be checked from outside — which nothing did. 73 keys, one production caller (`dashboard-gen.py`) passing 73 positional values, and no assertion that those stay equal: add a 74th key without updating the caller and the 74th placeholder is left unreplaced in the rendered dashboard — no exception, no failing test, just a literal `{{SOMETHING}}` on the page; add a 74th argument with no key and the value is discarded instead. **Both directions, because arity alone would not have helped:** a key with no `{{KEY}}` in the template is a DEAD replacement (computed, passed through a 73-argument call, stored, never substituted) and FOUR already existed when this landed — `ACTIVE`, `POLICY_022_TOP`, `N_INFO`, `TOTAL_ALL` (measured 2026-09-01), i.e. the common drift is adding key+argument and forgetting the template. The dead set is asserted EQUAL to a baseline, not merely non-growing, the discipline `test_ci_scanner_lib_reachability` uses for dead functions: a new dead key fails because it is not in the baseline, and wiring one up ALSO fails until it is dropped, so the allowlist cannot quietly accumulate. The reverse orphan direction is asserted too — a `{{KEY}}` nothing supplies renders literally — with `CSP_NONCE` baselined because nginx `sub_filter` supplies it per request, which is otherwise indistinguishable from drift. **AST, not a line scan**: the call spans 73 lines, and counting `,` or regex-matching the call text breaks on a nested call, a trailing comma or a comment (a mutation test pins exactly that — `_build_replacements(a, fmt(b, c, d), e)` is THREE arguments). A `*args` splat is REFUSED rather than guessed, because it makes the count unknowable statically; that is fail-closed, not a skip. Four vacuity canaries (both files exist, the key list is populated, exactly ONE call is found — two callers means two arities and this guard would check neither — and the placeholder regex parses >50 hits, since a pattern matching nothing reports every key as dead). Six mutation self-tests against the REAL files, each reverted: 74th key with no caller update (2 failed), 74th key + placeholder but still no caller update, 74th caller arg with no key, key+arg added with the placeholder forgotten, the caller switched to a `*` splat (2 failed), and a baselined dead key wired up. Imports `_TEMPLATE_KEYS` from `scanner/lib` — the `test_ci_provider_labels_sync` / `test_ci_scanned_provider_invariant` sync-guard precedent, where the constant IS the subject | this PR |
| `scanner/tests/test_ci_dast_tracker_body_refresh.py` | `dast-full-scan.yml` keeps REWRITING the ZAP tracker's issue body from the newest run | RED-WHILE-FIXED, the mirror of the class every other row here guards. `zaproxy/action-full-scan` opens one issue from its `issue_title:` and thereafter only APPENDS a delta comment ("New Alerts" / "Resolved Alerts"); it never rewrites the body — and the body is what a reader sees first. Measured on #498: a body dated 2026-08-26 listing `CSP: style-src unsafe-inline` plus missing COEP/COOP/CORP as live, while that same issue's 2026-08-28 comment reported all four **Resolved** (#500 fixed them on 08-27). Four days of already-fixed MEDIUMs presented as current. Green-while-defeated hides a problem behind a reassuring surface; this hides an all-clear behind an alarming one, and it costs the same thing — a tracker that cries wolf gets muted, and a muted DAST tracker is how the nightly went 42 nights unwatched (#399). The step is deliberately additive: the action's comment stream carries deltas the body cannot, so only the body is replaced, and creation is left to the action (no tracker ⇒ documented no-op, never a second issue). Five properties pinned, each a way the step goes SILENTLY inert — no error, no red job, no visible change. **(1) `if: always()`**, asserted as exactly one `if:` at the step's derived key column. Copying the sibling notify step's `if: steps.zap.outcome == 'failure'` — the obvious edit — restores the whole bug, because the body would then only be rewritten on runs that FOUND something and a clean run could never clear a stale alarm. **(2) Title coupling**: `const TRACKER_TITLE` must EQUAL the ZAP action's `issue_title:`. The script finds the issue by title, so any drift makes the lookup match nothing, the step logs "nothing to refresh", and the job stays green while the body freezes again — read from both sites and compared, not asserted as a literal in one. **(3) `issues.update` with `body`**, not `createComment`; commenting is exactly what already leaves the body stale. **(4) The catch branch must not read like a clean result** — "I could not read `report_json.json`" and "no alerts found" must render differently, the distinction #502 exists to preserve. **(5) `issues: write` at workflow level**, #502's lesson one workflow over: that watchdog shipped INERT because its logic was reviewed and its token grant was not, and `issues.update` without the scope 403s inside a step nobody opens. Also pins that the ZAP outcome reaches the script through `env: ZAP_OUTCOME` rather than `${{ }}` interpolation (CWE-94 posture, uniform since #349). **Every check is scoped to the step's OWN block via `step_blocks`, and the probe proved why**: `issues.update(` occurs TWICE in this workflow — the sibling notify step calls it to reopen a closed tracker — so a whole-file `assertIn` stays green on the update→createComment mutation. Presence, not attribution; the shape that passed 1181 guards in #504. Six mutation self-tests against the REAL workflow, each PyYAML-validated so a caught mutation is a document GitHub would accept, plus seven detector self-tests on synthetic input (step boundaries, a step that only MENTIONS the name, a missing `script:` yielding "" rather than a false pass, quoted `'issue_title':`, and step keys not swallowing keys from inside the script body) | this PR |
| `scanner/tests/test_ci_watcher_states_consumed.py` | A watcher's computed state reaches a consumer instead of being dropped | `lychee-redirect-sweep.yml` wrote `state=error` and every downstream `if:` tested only `findings` or `clean`, so a lychee tooling blip produced a `::warning::` inside a GREEN job and nothing else — no issue opened, no issue closed, no red. That is expensive here specifically: `lint.yml`'s own suppression note records that the PR-time `link-check` runs `--accept '100..=599'`, so a 404 PASSES by design, and "if that sweep is ever removed OR GOES DARK, link rot has NO detector anywhere in CI". A sweep that silently errors IS going dark. `prowler-python-watch.yml` had the sibling shape with no output at all: `result_code=$?` captured and never read (shellcheck SC2034), and `PROWLER_VERSION=unknown` — what the script emits when PyPI is unreachable — printed the SAME "Still frozen" line as a real verdict, so "the ceiling holds" and "this watcher reached no verdict" were indistinguishable and both green. **SCOPED ON PURPOSE, with the measurement:** a survey across all 17 workflows reported four "unconsumed" states in `npm-publish.yml` that are all FALSE POSITIVES — those outputs are re-exported at job level and consumed as `needs.detect.outputs.*`, one inside a `run:` body rather than an `if:`. Chasing that indirection generically buys false alarms, and a guard people have to fight gets weakened rather than repaired (#414), so the state enums are DECLARED per watcher where they can be enumerated exactly. Terminal states are ALLOWLISTED rather than exempted by rule, asserted EQUAL in both directions so a stale entry fails too — that is the discipline that would have caught the original defect, since someone would have had to write down why `error` had no consumer (it is empty today: `clean`, `findings` and `error` all drive a step). Consumers are read from whole `step_blocks`, not lines, because a folded `if: >-` splits the reference from the literal and a line scan would report a LIVE consumer as missing — an under-read here is a false alarm, the direction that gets a guard deleted. The prowler half is scoped to the step's own block because `prowler_version` and the word `unknown` both appear elsewhere in that file as parse defaults, so a whole-file `assertIn` would pass while the BRANCH was gone (presence vs attribution, #504). Mutation self-test rewrites the real `error` arm to `findings` and confirms the detector orphans it, with a negative control asserting the arm IS found unmutated | this PR |
| `scanner/tests/test_ci_template_adopter_prereqs.py` | A `templates/` workflow does not ship a dependency the adopter cannot satisfy | `templates/` is the one directory whose contents run in OTHER people's repositories, so a defect there is invisible in this repo's CI — the file never executes here — and it propagates. The #415/#417 class, and the reason `workflow_and_action_files()` (which covers `.github/workflows/` plus composite actions, NOT `templates/`) is insufficient alone. **Two invariants, both found 2026-09-03.** (1) `uses: ./…` resolves inside the repository RUNNING the workflow, so an adopter missing that path gets `Can't find 'action.yml'` immediately. `templates/prowler.yml` and `templates/security-scan-suite.yml` reference `./.github/actions/token-expiry-gate` and `./.github/actions/datadog-ci-collect`, and both headers say *"NOT installed by scripts/setup.sh; copy it deliberately"* — which makes hand-copying the documented path while copying the workflow alone is not enough. **The finding is narrower than it first looked and the correction matters:** `setup.sh` DOES provision all three paths (it `mkdir -p`s both action directories and copies `scripts/token-expiry-gate.py`), so this is not broken for anyone who ran the installer; the trap is the hand-copier the header invites. Rather than assert a comment exists — the inert-assertion shape — the invariant is mechanical: **every local-action ref in a template must be a path the installer actually provisions**, so adding a ref without adding it to `setup.sh` fails here. (2) GitHub rejects configuration variables whose name starts with `GITHUB_`, so `${{ vars.GITHUB_TOKEN_EXPIRES_AT }}` in both templates was permanently the empty string — a shipped knob that could never work. It was harmless only by accident: `scripts/token-expiry-gate.py`'s `PROVIDER_ENV_KEYS["github"]` is the alias tuple `("GH_TOKEN_EXPIRES_AT", "GITHUB_TOKEN_EXPIRES_AT")` and `resolve_expiry_env` returns the FIRST non-empty, so the settable sibling one line above already fed the same provider — which is also why deleting the template wiring loses nothing. The aliases in the script and the action's `inputs:` deliberately STAY: an `env:` var or a secret of that name is legal, only a `vars.` reference is not, and the detector's canary pins that (`vars.GH_*`, `github.run_id` and `secrets.GITHUB_TOKEN` must NOT trip it). Enumerated from `git ls-files` over both trees, never a filesystem walk. Mutation self-tests drive `provisioning_problems`, the same pure function the real assertion calls (#504), with three synthetic refs because the two halves fail for different reasons and one case cannot tell them apart — a path that exists but is uninstalled, a path that does not exist, and a real installed action checked against an installer that copies nothing | this PR |
| `scanner/tests/test_ci_dependabot_auto_merge_fail_closed.py` | The Dependabot auto-arm refuses to arm when it cannot determine the changed paths | A DOCUMENTED CLAIM THAT WAS FALSE, on the control that carries the whole weight. `dependabot-auto-merge.yml` said *"Fail-closed: if `gh` errors we emit an empty string and the eligibility check below will not arm auto-merge."* It did not: `changed=$(gh pr diff … 2>/dev/null \|\| true)` yields `""`, the path loop reads one empty line from `<<< ""`, hits `[ -z "$path" ] && continue`, and finishes with `path_excluded=false`. Measured 2026-09-03 by EXECUTING the body with a stubbed `gh`: `CHANGED_PATHS=""` + `semver-patch` + `docker` → `gh pr merge --auto --squash`, **armed**. A `docker`-ecosystem Dependabot PR touches `Dockerfile` BY DEFINITION — the first hard-exclude — so the exact case the exclude exists for was the case that failed open, and `2>/dev/null` hid the reason. Stakes are set by the workflow's own note: `require_code_owner_reviews=false` and `required_approving_review_count=0`, so branch protection is the whole gate and "the hard-excludes above, not an approval step, are what keep sensitive paths on human review". **Why no config-shape assertion could catch it:** every `case` arm was present and spelled correctly the entire time — the defect is in what the loop RECEIVES, not what it matches, so `assertIn("Dockerfile", body)` stays green while the control is open (ADR-001 §4 / #404: execute the gate, do not parse it). So the guard runs the extracted body with `gh` stubbed to log its argv, and answers "did this arm?" from whether `pr merge` was invoked — the real observable. Six-case matrix: gh-failed, known-but-empty, `Dockerfile`, `.github/**` and semver-major all refuse; **an eligible pip patch still arms**, the no-regression case without which the guard would pass on a step that refuses everything and gates nothing usable. Fail-closed is asserted to be VISIBLE too (a PR comment explains the refusal) — silence here is the same class one step over. **Non-vacuity found something worth recording:** stripping the `PATHS_KNOWN` gate alone did NOT re-open the hole, because the sibling empty-list gate catches the same input. That is defence in depth, not a failed mutation, and the guard's own message ("check that possibility FIRST") is what surfaced it — so the reconstruction strips BOTH, and two further cases measure that each gate independently suffices. **Scope limit stated rather than hidden:** this workflow runs on `pull_request_target` for Dependabot branches only, so CI cannot exercise the real path on demand; the body executed here is the same text the runner runs, but the `pull_request_target` context is not reproduced | this PR |
| `scanner/tests/test_ci_no_secrets_in_if.py` | No `if:` condition anywhere — including `templates/` — references the `secrets` context | `secrets` is not an available context in ANY `if:`, at step OR job level, and GitHub rejects the file with `Unrecognized named-value: 'secrets'`. At JOB level that rejection takes the WHOLE workflow with it. Measured 2026-09-02 with actionlint 1.7.12 on `templates/security-scan-suite.yml:70`: `context "secrets" is not allowed here. available contexts are "github", "inputs", "needs", "vars"` — one `if:` on an OPTIONAL Datadog job meant `codeql`, `semgrep`, `trivy`, `gitleaks` and both `osv_scanner` jobs never ran either. `templates/prowler.yml:96` carried the same expression at step level. **`templates/` is in scope and that is the whole point**: `_ci_guard_util.workflow_and_action_files()` covers `.github/workflows/` plus composite actions and NOT `templates/`, which is the #415/#417 class — `templates/` ships executable workflows to OTHER repositories, so a defect there is invisible here AND propagates to adopters under a "copy it deliberately" header. Enumerated from `git ls-files` over both trees (never a filesystem walk — a gitignored local file reads red locally and green in CI) and filtered to files that actually declare `jobs:`, which is how a workflow is told apart from the `templates/*.example.yml` config files; a hand-written file list is the same failure one level up (#501). Handles the block/folded `if: >-` forms by consuming the deeper-indented continuation, so a wrapped expression is not invisible to a single-line scan. Direction is FORBIDDEN-token presence, which can only over-report (ADR-001 §1's exemption) — but comments are stripped anyway, because the fix for this defect QUOTES the broken line in an explanatory comment and an unstripped scan would flag the documentation; `test_a_commented_out_reference_is_not_flagged` pins exactly that, line-anchored to a comment line rather than `assertIn` over raw text (the inert-assertion meta-guard caught that first draft). Five canaries: >= 15 workflow files found, BOTH trees non-empty, every file decodable, the detector fires on a planted job-level reference, and it does NOT fire on the legitimate `secrets` uses in `with:`/`env:`. Mutation self-test rewrites the real `templates/security-scan-suite.yml` back to the `secrets` spelling and drives the real detector | this PR |
| `scanner/tests/test_ci_pii_check_executes.py` | The `pii-check` step actually RUNS `hooks/pii-check.sh` | The worst instance of this repo's signature class to date, because it sat on a REQUIRED check. From 2026-08-26 (#496) to 2026-09-02 the PII step scanned **nothing** and reported success every run. A `#` comment sat between two `\`-continued `find` lines; bash removes `\`+newline BEFORE tokenizing, so the `#` opened a comment on the JOINED line and terminated `find`, leaving `-print0 \| xargs -0 -r bash hooks/pii-check.sh` as a separate command whose first word is `-print0`. Measured on run 33596066956, a GREEN push to `main`: `line 10: -print0: command not found`, raw `find` output in the log, hook never invoked. Green because the default `run:` shell is `bash -e {0}` with no pipefail — 127 in the LEFT half of a pipe, `xargs -0 -r` sees EOF and declines, pipeline status is the right half's 0. **Introduced by the PR that was fixing this very command**, and by the explanatory comment written for that fix. **Why no config-shape assertion could have caught it:** the string `hooks/pii-check.sh` was present and correct the whole time — a `assertIn("hooks/pii-check.sh", body)` guard stays green on a command that never runs, and `test_ci_required_jobs_exist.py` asserts only that the JOB EXISTS. Presence vs attribution, one level up from #504. So this guard EXECUTES the extracted `run:` block (ADR-001 §4 / #404) in a tmpdir and asserts **the hook's own verdict line appears** — the only evidence it ran, since `find`/`xargs` never print it. **Exit status alone is insufficient and this is the trap:** once the body carries `set -euo pipefail` the BROKEN version also exits non-zero (127), so a status-only assertion passes on the exact regression it exists to catch. Both directions pinned (planted PII ⇒ non-zero + verdict line; clean tree ⇒ 0), plus a positive control on the HOOK itself, because a detector that finds nothing produces the same green by another route. The fixture's `/Users/<name>/` pattern is ASSEMBLED AT RUNTIME into a tmpdir — a committed one would be flagged by this hook and by the repo's push-protection ruleset. **The structural half of the fix is asserted too:** the `find` is now ONE physical line and `test_no_line_continuations_in_the_step_body` fails if anyone re-wraps it, which makes the arrangement impossible rather than merely detected. Non-vacuity reconstructs the historical `\`-continued form and covers BOTH sub-shapes, because they fail DIFFERENTLY and only one is caught by pipefail: comment before the last continuation ⇒ orphan starts with `-print0` ⇒ 127, caught; comment earlier ⇒ orphan starts with `!` ⇒ **bash reads it as pipeline NEGATION and the step exits 0 even under pipefail** (measured 2026-09-02). That measurement is why the guard, not `set -euo pipefail`, is the real control | this PR |
| `scanner/tests/test_ci_junit_reporter_live.py` | The `Publish scanner unittest report` step stays configured so it can actually run | GREEN-WHILE-DEAD in a REPORTER rather than a gate — worth saying, because every other row here protects enforcement. Measured 2026-09-02 on run `33578709890`, a **green** `push` to `main`: the step printed `##[error]Failed to retrieve root test suite from file (test-reports/coverage.xml)` and `##[error]Failed to create checks using the provided token. (HttpError: Resource not accessible by integration)`. Both causes are STRUCTURAL rather than intermittent — a workflow-level `contents: read` and a glob that always matches `coverage.xml` — so they reproduced on every run, and neither is fatal, because `fail_on_parse_error` and `fail_on_failure` both default to `false`. An `##[error]` inside a green job is invisible: no red check, no annotation, nothing in the Actions list. The `JUnit Test Report` check run this repo believed it published had never once existed. **(1) `report_paths` is cross-referenced against the PRODUCING step**, not pinned as a literal: it must EQUAL the `--junitxml=` path two steps up. The old value was the glob `test-reports/*.xml`, which also swept in the Cobertura `coverage.xml` written by `--cov-report=xml:` — a coverage report handed to a JUnit parser. Cross-referencing means relocating the file updates both sides or fails here, where a literal would pin only one. **(2) Either/or on the check-run API call**: creating a check run needs `checks: write`, and `lint.yml` grants `contents: read` and nothing else, so the call 403s by construction. The invariant is EITHER the job's effective `permissions` carry `checks: write` OR the step sets `annotate_only: true` (the action documents it as "will not create a check run"). Either shape is legitimate; having NEITHER is the regression. Effective permissions are read job-level-first via `_mapping_under`, the job-level counterpart of the column-0-only `top_level_mapping`, ended by `block_ends_at` so a comment cannot truncate the mapping and hide a grant beneath it (#419). **The `checks: write` arm carries a POSITIVE CONTROL** (`test_permission_arm_is_reachable`): grant it AND delete `annotate_only`, and the detector must go quiet. Without it the deletion test would still pass if that arm were dead text — the finding would fire for the right reason by accident, which is probe-checklist item 8's whole point. One detector (`reporter_findings`) that all five mutation self-tests drive DIRECTLY, so they cannot pass against a re-implementation the way #504's `TestAutoReleaseTriggerScoping` did: the historical glob, `annotate_only` deleted, `annotate_only: false`, the permissions positive control, and the action swapped out (fails closed rather than vacuously finding no reporter) | this PR |
| `scanner/tests/test_ci_no_exact_bash_diagnostics.py` | Tests do not pin version-specific Bash/coreutils wording, and no new download is piped straight into an extractor or shell | no diagnostic phrase in a live string literal under `scanner/tests/**` (`ast` for Python, comment-stripped lines for shell; docstrings and comments exempt, this file excluded); every piped `curl`/`wget` download in GitHub workflows, action entrypoints, workflow templates with top-level `jobs:`, and `scripts/docker/*Dockerfile` fails with the empty `KNOWN_PENDING` list | this PR |

### Related enforcement (not a pytest guard)

- **`workflow-fork-guard`** (`lint.yml`) audits `pull_request_target` workflows
  for the head-repo fork guard (OWASP A08); wired into `lint-gate.needs` so it is
  merge-blocking (#203).
- **`Security Scan Gate` severity block** (`security-scan.yml`) fails the build
  on any CRITICAL scanner finding; HIGH findings warn only (#206).

## Why two required checks matter

`main` branch protection requires exactly two status checks: **`Lint`** (the
`lint-gate` aggregator in `lint.yml`) and **`Security Scan Gate`** (the
aggregator in `security-scan.yml`). Both use the `if: always()` +
"`skipped` counts as success" pattern so that path-gated jobs don't block
docs-only PRs (see the `paths-ignore` vs branch-protection incident, #186).

The consequence: **any job that is not wired into one of these two aggregators'
`needs:` is invisible to branch protection** — it can fail without blocking a
merge. That is precisely the gap the topology guards
(`test_ci_gate_topology.py`, `test_ci_security_gate.py`) exist to catch.

The topology guards check that every *present* job is gated; they cannot see a
job that is **deleted entirely** (a removed job simply leaves the gated set, and
the aggregator stays green). `test_ci_required_jobs_exist.py` closes that
complementary gap by asserting the load-bearing security jobs still exist.

## Unguarded invariants backlog

**CLOSED 2026-09-08 (opened 2026-09-07) — the residual canary now fires on the
PR shape that would introduce a residual.**
`test_ci_catalog_doc_sync.TestTheDocAgreesWithTheRenderer` is the only check
able to catch the Markdown reduction's residual at a consumer, because every
other comparison in that file is computed from the reduction and therefore
agrees with itself. It needs `markdown-it-py`, so it skips in the package-free
`ci-guards` job and runs only under `scanner-unit-tests` — and a
catalog-`.md`-only PR sets `scanner=false`. Measured: four inserted lines
(a stray unmatched backtick, a real comment opener, a closing backtick) left a
reader seeing ZERO of 70 guard rows with 68 guard tests green.
Closed by the `renderer-canary` job — the "cheap third job" option, taken over
widening `scanner` (which fires kcov, minutes) and over installing into
`ci-guards` (which would silently falsify that job's documented package-free
property, asserted by nothing). It installs the pinned `markdown-it-py` oracle (1s, one
transitive dependency) and runs the three adjudicated classes in a few hundred ms, gated on
`ci_config` and wired into `lint-gate.needs`.

Verified by executing the real step body in all five directions: the measured
residual payload exits 1, a missing package exits 1, a wrong version exits 1, a
class that skips exits 1, and the clean tree exits 0.

Confirmed ON CI, by reading the job log rather than the green tick — the
distinction is the whole point, since the fail-open this job closes was a class
reporting `OK (skipped=1)` under a passing check. On #531 at two commits the
canary log shows `Ran 3` / `Ran 2` / `Ran 3` with all three adjudicating methods
`... ok` BY NAME, and zero skips. The one `skipped` match in that log is the
step's own `grep` line echoed by the shell, not a skipped test.

What #531 could NOT prove about itself: it edits `scanner/tests/*.py`, so the
`scanner` bucket legitimately matched and kcov ran. "Catalog-only PR fires the
canary and NOT kcov" was measured locally there (`scanner=false`,
`ci_config=true`) and is proven empirically by the prose-only PR that added this
paragraph — a doc change is the only shape that can carry that proof, which is
why the evidence lives here rather than in a test. The job is pinned by
`test_ci_guard_self_verify.canary_job_problems` with twelve mutation tests, each
reverting one token of the job, because an unpinned fix for a fail-open is one
token from being reverted with the suite green — measured on the `ci_config`
widening in #530. Three of the twelve are step-PARKING shapes, added one review
round apart as each previous fix was defeated: a comment, an `env:` block scalar,
and a heredoc body. The last is the only one `executed_shell` cannot read — its
own docstring names heredoc bodies as the single limitation that can hide an
unrun test — so this job simply refuses to contain a heredoc, which is honest
because it has none by design. The count says five in older revisions of this row;
it was wrong before this PR and is derived by AST in review now. **That list of
three is not an enumeration of the class, and an earlier revision of this row read
as though it were.** `executed_shell` models no control flow, so `exit 0` as the
first line of the run body — one token, cheaper than any of the three — parks the
step with `canary_job_problems()` returning `[]`, zero test output and exit 0;
`if false; then ... fi`, an uncalled function wrapper and `set -n` all measure the
same. Proving a shell script reaches its end requires running it, so this is a
limit of static text analysis rather than a defect in the check, and it was
PRE-EXISTING AND REPO-WIDE rather than something this job introduced — measured:
the same `exit 0` injected into the `ci-guards` job's run block gives
`guard_job_problems() == []`, and that sibling predates this row. Every guard that
proves a job runs by scanning executed text falls the same way. `renderer-canary`
IS inside `test_ci_required_graph_not_disabled`'s graph (one of its 23 nodes), and
an early `exit 0` is outside that guard's stated scope rather than a gap in it:
that guard exists as the complement of EXECUTION, forbidding runner-consumed keys
because something else was meant to cover the shell body.

**CLOSED for these two jobs by an EXECUTION PROOF, not by patching shape five.**
Patching would have been the third fix to an enumeration, which ADR-001 §5 names
as the signal to invert.

**The first attempt at that inversion was wrong, and it is recorded here because
the way it was wrong is the reusable part.** It made the last line of each work
body publish a constant `ran=true` and argued that the line "is reachable only by
executing everything above it". It is not. Reaching the last line is not the same
as having run the work — close a parking construct *above* the publish line and
the shell falls straight through it. An adversarial pass measured the defeat end
to end on `ci-guards`:

```bash
if [ "${CLAUDESEC_FULL_GUARDS:-}" = "1" ]; then   # inserted
# ...the entire work body, untouched...
fi                                                # inserted, one line above
echo "ran=true" >> "$GITHUB_OUTPUT"               # unchanged
```

`job_ran_proof_problems() == []`, `guard_job_problems() == []`, the full
1255-test suite `OK`, and the step exiting 0 with `ran=true` written and **zero
tests run** — for two inserted lines in one job, against a claim that the cost
was "several coordinated edits across two jobs". `case ... esac` measures the
same, so it is a class and not a spelling of `if`. Worst of all, the fixture had
listed `if false; then ... fi` among the shapes it closed, but only because it
put the marker *inside* the `if`; the attacker moves `fi` up one line. **A
fixture that picks the weak variant of a shape reports the shape as closed.**

The property a marker actually needs is DOMINATION — every path reaching it must
have executed the work — and no amount of text analysis establishes domination.
A **data dependency** gets closer: compute the published value *from* the work, so
parking the work leaves its source unbound and the publish line dies. That closed
the parking class, and a second pass then closed two more shapes on top of it
(a seeded source variable; a `|| true` that let a red suite publish a real count).

**A third pass defeated all of it, and found what the three versions had in
common.** Each derived its proof from a blob whose SCOPE and VERDICT were both
decided inside that same blob. Measured on the real body, each with every static
guard returning `[]`:

| edit | result |
| --- | --- |
| `cd /tmp/decoy` before an unchanged `discover` | exit 0, published `ran=1`, **zero real guards ran** |
| `-k '*bucket*'` appended to `discover` | exit 0, published `ran=18` of 1264 |
| red suite whose output has a column-0 `OK` line (with a trailing space), failure branch neutered | exit 0, published `ran=2`, suite `FAILED` |

**None of those forges a number.** The counts are genuine — the `cd` target,
everything after `-p`, and the presence of an `OK` line were simply never pinned,
and `2>&1` lets a failing run put `OK` into its own output. So the `^OK` check
added by the second pass was never a second *independent* reading; it re-read a
blob the failing run controls. The old `_DISCOVER_RE` was a substring test that
stopped matching at `-p`, which is why an appended argument was invisible.

**Fixed by moving the three unpinnable things out of shell text** into two
tracked runners, `scanner/tests/_ci_guard_runner.py` and
`scanner/tests/_ci_canary_runner.py`. Each derives its scan root from its own
`__file__` (so the working directory cannot redirect it), refuses arguments
outright (so there is no filter to append), and prints a count only when
`TestResult.wasSuccessful()` (so the verdict is structural rather than grepped).
The canary runner additionally treats a SKIP as a failure and a missing or
wrong-version oracle as a hard error rather than a skip — the fail-open it exists
to close. Both steps are now a single line, and `job_ran_proof_problems` matches
that line **anchored whole**, rejecting a `cd` in front, an argument behind, a
pipe, or a `|| echo N`. Re-measured after the change:

| attack | caught by |
| --- | --- |
| `cd` before the invocation | static guard (and exit 2 at runtime) |
| `-k` appended | static guard (and exit 2 at runtime) |
| `\|\| echo N` swallowing a failure | static guard |
| body parked around the publish line | runtime — `ran: unbound variable`, nothing published |

The adjudicator table lives once, in the canary runner, and
`CANARY_CLASSES` is pinned equal to it so the two copies cannot drift.
`descriptions=False` has no successor and that is deliberate: nothing parses
prose any more, so the false-alarm it prevented (a docstring on an adjudicating
method moving `... ok` onto a second line and turning documentation into a red
build) cannot happen.

**A fourth pass then defeated the driver design too**, on the one thing still
carried in shell: the published value passed through `$ran`, and the guard pinned
that by counting `^ran=` assignments. Bash binds a variable many other ways.
Measured — work parked, one line seeded above it — every one of these published
`ran=9999` at exit 0 with the guard silent, while a plain `ran=9999` was caught:

```text
read -r ran <<<   printf -v ran   declare ran=   export ran=
mapfile -t ran    let ran=        (( ran = ))    for ran in
IFS= read -r ran < <(...)         step-level `env: ran:`  (zero shell lines)
```

The pin worked for exactly the spelling it enumerated — the same failure mode,
now four times over. **So the variable was removed rather than the list
extended.** Each runner prints its own `ran=<count>` and the step appends it:

```bash
python3 scanner/tests/_ci_guard_runner.py >> "$GITHUB_OUTPUT"
```

Nothing is left to bind. The step's executed shell is now checked EXHAUSTIVELY —
`set -euo pipefail` plus that one anchored line, nothing else — so a `cd`, an
appended argument, a pipe, a `|| true`, a different redirect target, a second
`$GITHUB_OUTPUT` writer, or the `if`/`fi` a parking construct needs are all
rejected as extra lines. Parking additionally appends nothing at runtime, so
`lint-gate` fails closed independently of the static check.

**Mutation scoring found four of its own tests worthless or dangerous before
this shipped.** `if argv:` in the guard runner, `if result.skipped:` in the
canary runner, and the
canary's oracle check each scored **0 red** — nothing was holding them. The skip
test was the instructive one: it produced a skip by withholding the oracle, which
trips the oracle check *first* and returns before the skip logic is reached, so it
passed for a reason unrelated to what it named. Each branch now has a synthetic
target module that isolates it.

The fourth was worse than worthless. The argument-refusal test drove the **real**
runner, so removing `if argv:` made it fall through to discovering
`scanner/tests` — which contains that test, which spawns the runner again.
Unbounded recursion: the mutation row hung for 18 hours before it was killed, and
in CI it would have burned the job timeout instead of failing. It now drives a
copy in a temp directory, and the same mutation scores 1 red in seconds. **A test
that drives the thing it lives inside needs an explicit bound**, and mutation
scoring is what surfaced it — the passing suite never did.

**A fifth pass found that moving the proof into Python RELOCATED the unpinned
surface rather than closing it.** Three defeats, each measured end to end with
the whole guard suite reporting `OK (Ran 1258 tests)`:

| attack | edit size | effect |
| --- | --- | --- |
| short-circuit inside a runner | 4 lines | `ran=1264`, exit 0, **zero guards run** |
| `outputs.ran` parked in a `#` comment | 1 line | the published value becomes a constant |
| publishing step ≠ invoking step | 2 lines | every exhaustive check describes a step nobody reads |

The first is the sharp one. Four lines at the top of `main` —

```python
if GUARD_DIR.name == "tests" and (GUARD_DIR.parent / "checks").is_dir():
    print("ran=1264")
    return 0
```

— made the runner print a positive integer and exit 0 having discovered nothing,
which `lint-gate`'s `[1-9][0-9]*` accepts. An `os.environ["GITHUB_ACTIONS"]`
spelling measured identically, on both runners at once. Nothing saw it, and the
reason is structural rather than an oversight: the one test that *executes* a
runner drives a **copy in a temp directory with a scrubbed environment**. That is
deliberate and correct — it is what bounds the recursion described above — but it
means the copy never sees the CI environment or the repository layout, so a
branch keyed on either is invisible to it *by construction*. Behaviour testing
cannot reach what the fixture cannot reproduce.

`runner_publication_problems` therefore READS the runner source, with an AST, and
pins three things: exactly one `ran=` publication site and it interpolates the
name the run binds (`result.testsRun` / `adjudicated`); `main` returns 0 exactly
once, as its final statement; and neither runner reads the environment. The
middle one is what kills the branch rather than one spelling of its condition —
with no early success exit, a body that skips the work cannot reach an exit code
the job treats as a pass, whatever it keys on. The location-conditional spelling,
which reads no environment at all, is caught by it; an `os.environ`-only fixture
would not have reached that spelling.

The second defeat is presence-vs-attribution for the fourth time in this repo:
the `outputs.ran` reference was searched in the RAW job block, so the canonical
`ran: ${{ steps.guards.outputs.ran }}` surviving in a comment satisfied it while
the live value was the literal `9999`. The sibling `canary_job_problems` already
carried the comment-stripped defence and says so in its docstring; this function
had simply not been brought along. The third is two independent selections never
tied together — `proof_steps` picked by the invocation, the published value
picked by the step id — so the exhaustive "the step does nothing else" check
could be applied to a step whose output nobody reads. Adding `if: false` to the
invoking step then made it a complete fail-open, caught only by
`test_ci_required_graph_not_disabled` in another file, which means this
function's own guarantee did not hold.

**What is still open, stated because a defence that reads complete and is not is
the failure this document exists to catch:** the regress does not terminate
inside the workflow. `lint-gate`'s comparison lives in a `run:` body and is
parkable the same way — **defence in depth, not closure**. What terminates it is
outside this file: branch protection requiring the `Lint` context, and GitHub
evaluating `needs:` itself. And the static guard still cannot see control flow:
it returns `[]` on the parking mutations above, by design. What rejects those is
the shell at runtime, pinned by tests that execute the real parked bodies.
Scoped deliberately to the two guard-running jobs rather than all 23 nodes: those
two exist to prove other things run, and they are the two where the hole was
measured. Twenty-three proofs of unmeasured per-job value would be a bigger diff
than its evidence. The `<<` refusal is likewise a substring test, not a heredoc
parser: it also fires on `echo "shift: 1 << 2"` and `: $(( 1 << 2 ))`, which fail
closed and do not belong in this step.

**A sixth pass measured what the AST pin does not cover, and corrected a claim
this document made.** Three more defeats, each green at `OK (Ran 1261 tests)`:

| attack | edit | effect |
| --- | --- | --- |
| `PATTERN = "test_ci_[pfmdg]*.py"` | **1 line** | `ran=406` — a genuine count over 406 of 1253 tests |
| fabricate `result` behind a location condition | 13 lines | `ran=1264`, exit 0, **zero tests run** |
| `adjudicated += 1; continue`, same condition | 4 lines | `ran=3`, exit 0, **zero adjudicators run** |

The first is the sharp one, and it is the *pass-3* defeat — `cd /tmp/decoy`,
`-k '*bucket*'`, where the scope is the lie and the count is genuine —
reappearing one level down after being closed by moving scope *into* the runner.
Moving it there removed the shell surface; it did not pin the value. Two reasons
nothing saw it, both general shapes rather than oversights: the
`result.testsRun < len(files)` floor derives `files` from the **same** `PATTERN`,
so narrowing the pattern narrows both sides and the comparison stays true — a
floor computed from the thing it bounds cannot bound it; and every
temp-directory fixture name (`test_ci_pass`, `test_ci_fail`, `test_ci_m0`,
`test_ci_decoy`) survives a pattern keeping `[pfmd]`, so the behaviour test
cannot see a narrowing it happens to survive.

`guard_runner_scope_problems` closes it by comparing the discovered set against
`git ls-files` — data, not text, the idiom already used for `ADJUDICATORS` vs
`CANARY_CLASSES`, and against git rather than the filesystem because an
untracked local file is not what CI builds from. The canary runner needs no
equivalent: its scope *is* `ADJUDICATORS`, already pinned. Redirecting
`GUARD_DIR` measured the same way (`ran=1` with one decoy test) and is closed by
the same check.

**A seventh pass found that sentence overstated, and it is corrected here.** The
scope check reads the CONSTANTS; it never establishes that `main` uses them.
Leave `GUARD_DIR` and `PATTERN` untouched and scan elsewhere behind the same
location condition that beat pass 6:

```python
_d = GUARD_DIR.parent / "decoy"
_scan = _d if _d.is_dir() else GUARD_DIR
files = sorted(_scan.glob(PATTERN))
```

Both pins return `[]`, the suite is `OK (Ran 1262 tests)`, and the job publishes
`ran=1` having run one decoy test. The temp-directory copy has no sibling
`decoy`, so it takes the fallback and the behaviour test stays green — an
*unconditional* redirect is caught only by that test's non-vacuity assertion. A
decoy placed outside `scanner/tests/` also falls outside the check's own prefix
filter and outside `test_ci_catalog_completeness`'s glob. So the accurate claim
is **constant rebinding is closed; constant non-use is not** — the fifth
appearance of presence-vs-attribution in this series. It is the same boundary
the fabrication residual sits on: the runners' source is trusted, and closing
this would mean enumerating how `main` may spell its scan root, or executing the
runner in place, which recurses.

**What pass 7 did close is cheaper and is not in the runner's trusted source at
all.** Two lines in any guard module —

```python
def load_tests(loader, tests, pattern):
    return unittest.TestSuite()
```

— make `discover` collect nothing from it while the file still exists, is still
tracked, still matches `PATTERN`, and so still counts in `len(files)`. Measured:
1262 tests became 1251 at `OK`, with the published count genuine. `load_tests`
is a documented `unittest` hook, so this is a supported way for a module to
leave the run. It is invisible from the other side too: pytest does not honour
it, so the same file gave `Ran 0 tests / NO TESTS RAN` under `unittest` and
`11 passed` under pytest — and `scanner-unit-tests`, the job that would have
caught it, is gated on the `scanner` bucket and does not run on the
workflow/docs/template-only PRs this job exists for. The `testsRun < len(files)`
aggregate floor is therefore replaced by a **per-file contribution** check:
every discovered file must contribute at least one collected test, verified
before the run so the verdict does not depend on what the run reports.

## Pass 8: the trust boundary is wider than the two runners

The paragraph above claimed the per-file check was "the lesson the canary runner
already paid for one level up". **That claim is withdrawn.** The canary's lesson
was that a per-CLASS *count* floor fell to parking the one adjudicating method,
and only a per-METHOD floor saw it. A per-FILE *contribution* check is the same
count-floor shape one level down, and a pass measured it falling the same way:

| attack | edit | effect |
| --- | --- | --- |
| `setUpModule` raising `SkipTest` | **2 lines** | `ran=1251`, exit 0, suite `OK (skipped=2)` |
| `load_tests` returning ONE synthetic test | 5 lines | `ran=1252`, exit 0, suite `OK` |
| `C.__module__ = "test_ci_<victim>"` | 1 line | a class defined anywhere claims any guard file's stem |

The third is **fixed** here. The first per-file check walked the aggregate suite
reading `type(test).__module__` — attribution by *attribute*, and the attribute
is writable. Discovery now runs one file at a time and the union is what
executes, so a sub-suite belongs to the file it was discovered in whatever its
classes claim about themselves. Same count (`ran=1262`), no measurable cost.

The first two are **not** fixed, and the skip one cannot be fixed the way the
canary fixes it. `_ci_canary_runner` rejects any skip outright; `ci-guards`
legitimately reports `OK (skipped=4)` in CI, because the renderer-adjudicated
classes skip without the oracle — which is exactly why `renderer-canary` exists
as a separate job. The job is admissible on a broad path bucket *because* it
installs nothing, installing nothing means legitimate skips, and with legitimate
skips present a skip used to silence a guard is indistinguishable from intended
behaviour without an allowlist keyed to those three classes.

**So the trust boundary is not "the two runners' source" — it is every guard
module.** `unittest` gives a module documented ways to leave the run that no
count can see, and a suite cannot establish its own completeness from inside
itself. Eight passes have walked one rung at a time — publication, binding,
scope, per-file, per-test — and the terminal rung is a manifest of every test
id, which is itself a one-line edit. What these checks buy is not closure: it is
that each weakening is a reviewable edit to a tracked file rather than an
argument appended to a shell line. Say that, rather than claiming a rung closed
a class.

One structural note, recorded rather than fixed: the denominator of this whole
ecosystem is the `test_ci_` **filename prefix**, hardcoded in at least three
places (the runner's `PATTERN`, `test_ci_catalog_completeness`'s glob, and the
scope check's own filter). A guard renamed outside that prefix disappears from
all three consistently. It also requires editing the inventory and the catalog,
so it is a three-file diff rather than a one-line one.

The other two are one class, and they are **not closed**. This document
previously said a fabricated `result` "would be an unmistakable diff rather than
four innocuous-looking lines". That is withdrawn: the measured diff is thirteen
lines and reads no more alarming than the short-circuit above it. **The runners'
source is TRUSTED**; what the AST pins buy is that the publication site cannot
become a constant, and what protects the binding is review. Pinning the binding
as well would mean enumerating its shapes — one assignment, from this call, at
this position — and ADR-001 §5 names the third patch to an enumeration as the
signal to stop rather than add a fourth. Both runners are exposed symmetrically:
the canary's behaviour test drives a shim copy in a temp directory too, so a
location-conditional branch is invisible to it by the same construction. An
unconditional version of the canary attack *was* caught by
`test_the_canary_runner_rejects_every_non_pass`; the conditional one was not.

RESIDUAL STILL NOT ZERO. This closes the reachability gap, not the evasion class:
`MAX_SILENT_PASS_SHAPES` remains a ceiling of 14, and `rendered_markdown` still
closes four enumerated vectors rather than the class. What changed is that the
check able to SEE the residual now runs on the PR shape that would introduce
one.

A standing list of CI invariants that are **not yet** protected by a guard,
triaged by the same bar used to add one (an incident, past or plausible, where
*silent* weakening disables enforcement — no incident means it likely is not
worth a guard, to avoid sprawl). Reviewed 2026-06-19; re-triaged 2026-06-22
(all Tier-3 workflows confirmed KEEP-AS-MONITOR — decision unchanged; the
`workflow_run` trigger added to `provenance-verify.yml` in #263/#264 is already
covered by `test_ci_provenance_verify.py`). **Quarterly ADR-001 adversarial
audit 2026-07-28** (issue #297): all 38 `test_ci_*.py` guards re-audited — see
"Quarterly audit 2026-07-28" below for the comment/unhandled-form findings fixed
and the matcher-completeness backlog opened. **Re-reviewed 2026-08-10** (see
"Backlog sweep 2026-08-10" below): the Tier-3 list was checked against the live
workflow set for the first time and was found to be *stale by omission* —
`guard-audit-reminder.yml` had never been triaged into it. **Quarterly ADR-001
adversarial audit 2026-08-26** (issue #297): 57 guard files / 1102 tests
re-audited — see "Quarterly audit 2026-08-26" below. The matcher classes came up
empty; the finding was an ENUMERATION gap (`hooks/` outside the ERE guard's scan
set), and following it into the hooks surfaced a live defect no guard covered.

### Tier 2 — incident-backed (now implemented)

Both former Tier-2 candidates landed in #258 and are now in the Catalog above:

- `test_ci_prowler_version_pinned.py` — exact `prowler==${PROWLER_VERSION}` pin
  in `Dockerfile` (#237).
- `test_ci_dockerfile_base_pinned.py` — `@sha256:` digest pins + the alpine minor
  freeze (`3.20` when written; moved to `3.23`, the last minor on the py3.12
  line, in #479) + version-agnostic site resolution (#233/#234/#220).

### Tier 3 — monitor only (no guard yet; would be sprawl)

- **Auxiliary scheduled workflows** — `prowler-python-watch.yml`,
  `dashboard-refresh.yml`, `og-meta-verify.yml`: none is a required status check
  and none runs on `pull_request_target` with a write token, so silent weakening
  does not disable a merge gate. Add a guard only if one later gains enforcement
  responsibility (becomes required, or gains a write-token PR trigger).

  **Decision (2026-06-19): no dedicated "promotion-watch" guard.** Both ways one
  of these could *become* enforcement-bearing are already covered, so a guard
  asserting "they stay non-required / non-`pull_request_target`" would be
  redundant (the no-incident-it-catches bar fails):
  - *Gains a `pull_request_target` trigger* → the `workflow-fork-guard` job audits
    **every** `pull_request_target` workflow for the head-repo fork guard and is
    wired into `lint-gate.needs`, so a promoted-but-unguarded workflow fails the
    required `Lint` check.
  - *Becomes a required status check* → that is branch-protection drift:
    `test_ci_branch_protection_codified.py` pins `DESIRED_CONTEXTS` to exactly
    `Lint` + `Security Scan Gate`, and `protection-drift-watch.yml` reports any
    live divergence nightly.

  (`og-meta-verify.yml` already runs on `pull_request` — not `_target` — with
  `pull-requests: write`; a switch to `pull_request_target` is the case the
  fork-guard job catches.)
- **DAST trigger invariants** — `dast-baseline.yml` (`pull_request`) and
  `dast-full-scan.yml` (`schedule:`) triggers are already asserted by
  `test_ci_security_gate.py`; no separate guard needed.

  **Amended (this PR): declaring the trigger was never the same as the trigger
  FIRING.** `test_ci_security_gate.py` reads the workflow file, so it proves
  `schedule:` is written down — not that GitHub delivered it, that the workflow
  is enabled, or that any run succeeded. That difference is the whole of #399's
  surviving half, and it is invisible from inside `dast-full-scan.yml` (if the
  cron is dead, a self-check is dead with it). `dast-freshness-watch.yml` now
  covers it from outside and is itself guarded by
  `test_ci_dast_freshness_watch.py` — added to the Catalog above, not to this
  list, precisely so it does not become the next entry that "had never been
  triaged".

- **`guard-audit-reminder.yml`** — the quarterly ADR-001 audit notifier. Added to
  this list 2026-08-10; it had been the ONE workflow with zero mentions anywhere
  in this document, which is itself the finding: the Tier-3 list was written as a
  point-in-time triage and nothing re-checked it against the live workflow set,
  so a workflow added later was neither guarded nor consciously un-guarded.

  **Decision (2026-08-10): KEEP-AS-MONITOR, no dedicated guard.** Its header
  states two invariants — never `pull_request`/`pull_request_target`, never a
  required status check — and both are covered by the same two mechanisms that
  cover the other Tier-3 workflows (`workflow-fork-guard` in `lint-gate.needs`;
  `DESIRED_CONTEXTS` in `test_ci_branch_protection_codified.py` plus the nightly
  `protection-drift-watch.yml`). Note the asymmetry with
  `protection-drift-watch.yml`, which DID earn a guard
  (`test_ci_drift_watch_not_silent.py`): that one is a *drift detector* whose
  silence means "no drift", so a degraded notifier actively misleads. This one
  only opens a reminder issue; if it silently stops firing, the audit is late,
  which is visible the moment anyone looks at the issue list. Different blast
  radius, different tier. Promote it if it ever gains enforcement responsibility.

- **`uses:` version-comment correctness vs the pinned SHA.**

  **Decision (2026-06-24): no version-comment guard.** A guard asserting the
  `# vX.Y.Z` comment matches the pinned SHA's actual tag would need to resolve
  SHA → tag via the GitHub API — a **network call**, which violates the
  stdlib-only / offline / no-subprocess constraint every guard here holds.
  A weaker *presence* check (every `uses:` has *some* version comment) is
  offline-feasible but would NOT have caught the real incident (a Dependabot bump
  that updated the SHA but left a STALE `# v4.2.2` comment on a `v7.0.0` SHA,
  normalized in the checkout-v7 cleanup) — it only catches a *missing* comment,
  not a wrong one. Crucially, the comment is **cosmetic**: `test_ci_gate_topology.py`
  already pins the 40-hex SHA (the actual supply-chain control), so a wrong
  comment is a readability/doc-accuracy wart, not a security regression — below
  the incident bar. Mitigation is a one-time normalization on each major action
  bump, not a guard.

- **A LOCKSTEP renumber of ADR-001 is unguarded, and both ADR-001 guards stay
  green through it.** Renumbering the Decision list *and* reordering `DECISIONS_BY_ADR`
  in `test_ci_adr_decision_numbering.py` **in the same commit** passes all 10 of
  that guard's tests while silently re-pointing every citation in the repo. The
  #434 review demonstrated it by in-memory mutation, with the control that makes
  the result trustworthy (ADR-001 §4):

  | Mutation | Result |
  |---|---|
  | ADR renumbered, the pin untouched (**control**) | FAIL — `test_numbers_map_to_the_same_decisions` |
  | ADR renumbered **+** `DECISIONS_BY_ADR` reordered, same commit | whole suite PASSES — both guards blind |
  | Append a decision, `DECISIONS_BY_ADR` untouched | FAIL — `test_no_extra_or_missing_decisions` (set equality) |

  The control failing is the whole reason the middle row can be believed: the
  harness demonstrably reaches the assertion, so its green is a measurement and
  not a misfire. The third row is why appending remains a deliberate one-line
  review moment rather than a hole.

  State the guarantee exactly, because overstating it is the error `b3fb4ea`
  corrected: the pin is **one-sided**. It does not make renumbering impossible —
  it forces a renumber to arrive as a **lockstep, reviewable diff** through a
  guard file instead of as an invisible one-line edit. It is a **review moment,
  not an impossibility.**

  **Does `test_ci_adr_citation_spelling.py` narrow this?** Not the renumber
  itself — it never compares a citation's number against the ADR, so a lockstep
  renumber produces **zero** findings from it. What it narrows is the *other half*
  of the compound failure. The invisible-spelling cohort is now **frozen and
  enumerated**: 12 keys in `GRANDFATHERED`, which can only shrink. Before, the
  cohort grew silently and nobody knew its size — #434 was the first count, and it
  found the whole never-triaged error population living inside it. So the next
  sweep after a renumber can read the invisible sites off one frozen list instead
  of re-deriving a five-spelling census, and no new one can be added.

  Said plainly, without softening: a lockstep renumber combined with the 11
  still-invisible spellings **rings no alarm in either guard**, and those 11
  remain outside `_CITE_RE` until someone canonicalizes them. The residual control
  is review — cite number **and** title, so a re-pointed number fails to typecheck
  against the title beside it.

  **Decision (2026-08-12): no guard.** Detecting a lockstep renumber means
  detecting an *intent* behind a diff that is internally consistent by
  construction; a date-vs-snapshot check was assessed in #434 and rejected by two
  independent reviewers as detecting an extinct cause (the pre-`9a530d6` cohort is
  closed, finite, and now audited to zero). Revisit only if a second renumbering
  ever lands.

- **A citation pair written without repeating the prefix is invisible past its
  first number, and the spelling guard permits it.** Found while writing that
  guard, by running `_CITE_RE` over the three spellings:

  ```text
  'ADR-001 §1/§4'              -> _CITE_RE sees ['1']
  'ADR-001 §1 and §4'          -> _CITE_RE sees ['1']
  'ADR-001 §1 and ADR-001 §4'  -> _CITE_RE sees ['1', '4']
  ```

  So un-chaining does not restore visibility — only repeating the anchor does. The
  ADR's advice said "write them out"; that sentence is corrected in this PR, and
  the guard's failure message now says *repeat the prefix*.

  **Decision (2026-08-12): flag the chain, permit the un-repeated pair.** A rule
  wide enough to catch it would have to treat any bare `§<M>` later on the same
  line as a second citation, and on **`b382641`** — the tree this decision was
  taken against — all **three** live instances of that shape were drift notes
  quoting a number as **data**: *"26 `ADR-001 §4` citations of which 23 meant §5"*
  in the catalog row above, the same sentence in the 2026-08 cycle retrospective,
  and the ADR's own reversal table. The count is anchored to a commit because the
  same pattern gives 6 on `6c9a387` and 7 on `dc3a959` — prose *about* this class
  is itself an instance of it, so this PR staled its own number. The cost argument
  is unaffected (the additions are the same drift-note category); re-derive before
  quoting the figure. Distinguishing
  a pointer from data is the un-mechanizable judgement #434 already named, so the
  broader rule would over-report on precisely the prose that documents this class.
  Pinned as a NAMED false negative
  (`test_the_un_repeated_pair_is_a_KNOWN_false_negative`) rather than left as an
  unremarked green, per ADR-001 §3's bar for shipping a known gap: the cost
  argument is the three false positives, and the revisit trigger is a real
  un-repeated pair landing as a genuine second citation.

### Stripper / haystack-narrowing audit 2026-08-07 (ADR-001 §6)

Scope: every function in `scanner/tests/test_ci_*.py`, `_ci_guard_util.py` and
`test_dashboard_no_inline_handlers.py` that NARROWS a haystack before an
assertion — comment strippers, block extractors, `case`/`esac` scopers,
step-block attribution, `on:`-block extraction, quote-state trackers,
continuation joiners. The question asked of each: *can it delete or skip a region
that CONTAINS the control being asserted, so the guard reads green while the
control is dead or absent?* Every finding below carries a runnable PoC on BOTH
sides — the real tool (bash / PyYAML / an HTML parser) and the consumer guard
function returning "invariant holds" — and each PoC is landed as a self-test.

Confirmed and fixed:

- **CRITICAL, `test_ci_security_gate.conditional_body_from`** — the block ANCHOR
  was searched in RAW text while only the BODY was comment-stripped. One line,
  `# was: if [ "$CRITS" -gt 0 ]; then exit 1; fi`, anchored the scan inside
  itself and returned ` exit 1; ` as the body. Bash exited 0 on a CRITICAL
  finding (merge allowed) while the guard behind the REQUIRED `Security Scan
  Gate` certified the merge block intact.
- **HIGH (live), `test_ci_docker_image_size_gate.breach_block`** — the balanced
  if/fi counter matched `\bif\b` anywhere, so the English word in
  `echo "… check the base image if this is unexpected"` unbalanced it; the
  function then returned the rest of `lint.yml` and an unrelated prowler `exit 1`
  9.5 KB away satisfied the gate. Measured: a 900 MB image against a 600 MB cap
  exited 0 in bash while the guard stayed green.
- **HIGH (latent), same root cause in `conditional_body_from`** — commenting the
  severity block out line-by-line leaves the count unbalanced, so the body ran to
  EOF; one ordinary `… || exit 1` step anywhere later in `security-scan.yml`
  turns that canonical "temporarily disable" edit green.
  **Both are now CLOSED, by different routes.** The docker-size half was fixed in
  place: it counts `if` only in bash command position and fails CLOSED when
  unbalanced. `conditional_body_from` was DELETED (#406) — three line-scanner
  fixes had each been defeated, so the invariant moved to a check that executes
  the gate and the defective function went with it. Deleting the consumer is a
  legitimate way to close a strip-order finding; for a defect this class it is
  the only one that scales.
- **CRITICAL, `test_ci_injection_surface.run_block_lines`** — collection of an
  inline `run:` scalar ends at the first comment-only line. That is EXACT for a
  plain scalar (PyYAML raises ParserError if one resumes after a comment) and
  WRONG for a quoted one, where `#` is literal content and the scalar keeps
  folding. PyYAML resolved `run: "echo` / `# not a comment` /
  `${{ github.event.pull_request.title }}"` to one command carrying the untrusted
  context; `injection_violations` reported nothing and none of the three
  tripwires fired — a CICD-SEC-4 RCE hidden in the scanner's blind spot. Closed
  by a fourth fail-closed tripwire (`unscannable_inline_runs`, zero hits on all
  18 scanned files).
- **MEDIUM (latent), `test_ci_compose_dashboard_hardening`** — `strip(extract(…))`
  ordering: a sibling service key written `redis:  # cache sidecar` (two-space indent) did not
  terminate the dashboard block, so the sibling's directives satisfied it.
- **MEDIUM (latent), `test_ci_dashboard_control_smoke.harness_step_block`** —
  step blocks ran to EOF, so a later job's job-level `timeout-minutes:` satisfied
  the per-step-cap assertion once the per-step cap was deleted.
- **HIGH (latent), `test_dashboard_no_inline_handlers._strip_scripts_styles`** —
  a literal `<script` inside an attribute value or an HTML comment opened a strip
  region, deleting live markup up to the next end tag. The previous docstring
  filed this under "direction FALSE POSITIVE (safe)" while describing it as
  removing MORE text than intended; those are opposite directions and the second
  is the bypass — the same mislabelling that hid #376's CRITICAL. Replaced with a
  tokenizer. `html.parser.HTMLParser` was rejected as the implementation: on
  Python 3.9.6 it swallows the markup after `</script/>` and
  `</script foo="a">` (fixed in ≥3.12), so it would make the guard's correctness
  interpreter-version-dependent in the miss direction.

Attacks executed that the guards REPELLED (recorded so the pass is auditable, per
ADR-001 §3 — a bare "CLEAN" is not a completed pass): a whole-block comment-out
of the severity gate (`conditional_body_from` returned no `exit 1`);
`jobs:  # comment` and `"jobs":  # comment` headers, which make `top_level_jobs`
return `[]` but trip the `assertIn("changes", jobs)` canary and the stale-allowlist
check in `test_ci_gate_topology`; `permissions:  # least privilege` in
`npm-publish.yml`, caught by the non-empty block canary; a commented sibling job
key against `test_ci_lychee_config._extract_job_block`, whose terminator already
tolerates `(#.*)?$` (the ordering there was inert, and is reversed anyway so the
new meta-guard's baseline stays empty); deleting the real per-step
`timeout-minutes` with no later job present (guard fired).

Codified as `test_ci_strip_before_match.py` (Catalog above): the two ORDERING
shapes are mechanically detectable, and resolving stripper aliases to a fixed
point turned the 2 hand-found sites into 3 detected ones. General over-stripping
is **not** mechanizable and no meta-guard is claimed for it — see that guard's
"What this guard does NOT claim".

### Quarterly audit 2026-07-28 (ADR-001, issue #297)

A full adversarial re-audit of all 38 `test_ci_*.py` guards (three independent
review passes; every finding reproduced with an executed proof, not a static
read). Three guards were confirmed CLEAN with the comment-evasion class
inapplicable by construction: `test_ci_lighthouse_perf_gate.py` (strict
`json.loads`), `test_ci_codeowners_invariants.py` (mirrors GitHub's own
CODEOWNERS grammar — no inline-comment syntax exists), `test_ci_compliance_keyword_guard.py`
(executes the real module and inspects the runtime `COMPLIANCE_CONTROL_MAP`, no
text surface).

**Fixed (Class 1 — comment/unhandled-form evasion; the natural "comment out the
control" regression path, the exact class ADR-001 §1 (shared comment-stripping
primitives) and §4 (non-vacuous mutation self-test) target):**

- `test_ci_net005_fail_escalation.py` — section built from raw lines; a
  `# fail "NET-005" ... "critical"` comment satisfied the escalation check while
  active code downgraded to WARN → now routes through `strip_comment_lines` +
  comment-survival mutation test.
- `test_ci_changes_job_merge_base.py` — imported only `join_continuations`; the
  `|| git diff` fallback / non-shallow fetch tokens satisfied the check from a
  comment → now `join_continuations(strip_comment_lines(text))` + mutation test.
- `test_ci_compose_dashboard_hardening.py` — `_strip_comments` kept trailing
  inline comments and the `no-new-privileges` regex is (necessarily) unanchored,
  so the token rode a trailing comment on an unrelated line → now strips trailing
  inline comments via `strip_inline_comment` + mutation test.
- `test_ci_dependabot_config.py` — used `non_comment_lines` (whole-line only); a
  required ecosystem token rode a trailing inline comment → now composes
  `strip_inline_comment` + mutation test.
- `test_ci_security_gate.py` (**required `Security Scan Gate` merge-block**, the
  #271 F-1 incident class) — surfaced by the mandated ADR-001 §3 review chain: a
  `;#exit 1` (a REAL bash comment — no space before `#`, verified the `exit 1`
  never runs) survived `strip_inline_comment` and satisfied the CRITICAL
  merge-block check while the active code was warn-only. Root cause was the
  SHARED primitive: `strip_inline_comment` required whitespace before `#`, but
  bash starts a comment after a command separator (`;`/`&`/`|`) with no space.
  Added a quote-aware, bash-word-boundary `strip_inline_comment_sh` and routed
  the three shell-scanning guards (`security_gate`, `net005_fail_escalation`,
  `changes_job_merge_base`) through it (+ metachar AND backtick mutation tests).
  The comment-start boundary set (whitespace + the bash metacharacters
  `;`/`&`/`|`/`(`/`)`/`<`/`>` + backtick) was proven complete by enumerating
  every ASCII preceding char against real `bash` (a further review pass found the
  backtick `` `#… ` `` form after the initial metachar set; both are now closed
  and confirmed). The whitespace-only `strip_inline_comment` is retained for
  YAML/Dockerfile callers, where `;#` is literal scalar content, not a comment.
  A **5th-pass** review (ADR-001 §3, the iterated adversarial pass) then found the
  ANSI-C `$'...'` case was NOT an over-strip but an **UNDER-strip** (false
  negative): `$'\''` is one escape-
  aware string, and a single-quote branch with no escape awareness ran off the
  line "in a quote" and never stripped the trailing `#`, hiding a dead `exit 1`
  from the gate. Modeled it (a `'` after an unescaped `$` opens an escape-aware
  string) + added ANSI-C mutation tests to the primitive, `security_gate`, and
  `net005_fail_escalation`. Remaining documented **over-strip** limitations
  (opposite direction — they drop live text → a false ALARM, never a silent
  bypass; none is triggered by the scanned blocks): cross-line quoted strings,
  heredoc bodies, and a command substitution `$(...)` closing inside a word
  (`x=$(cmd)#c` keeps `#c` literal, but the single preceding-char model cannot
  tell that `)` from a subshell `)`) — see the `strip_inline_comment_sh` docstring.
- `test_ci_injection_surface.py` — the twice-hardened block-scalar rule still
  missed single-line flow-style step mappings
  (`steps: [{run: "…${{ github.event.* }}…"}]`), leaving that `run:` body
  unscanned → added a grammar-complete flow-style extractor (ADR-001 §5) +
  mutation test. The multi-line-quoted flow scalar (unreassemblable by a
  no-PyYAML line scanner) is now caught by a **tripwire** (`unscannable_flow_runs`)
  that FAILS on the unscannable shape so an injection cannot hide in it — the
  author must use a block scalar or a single-line flow value (dormant on this
  repo: all `run:` are block style, so zero false positives). The
  multi-line-split `${{ }}` block-scalar form is **now closed the same way** —
  see the entry below.

**Class B follow-up — `strip_inline_comment_sh` adoption (this PR):**

The #383 sweep classified three further guards as **Class B**: they *do* catch a
plain deletion of the control, but they scanned shell with the whitespace-boundary
`strip_inline_comment`, so the same `;#` metachar adjacency that hid a dead
`exit 1` from the Security Scan Gate applied to them too. They waited on the
primitive rather than growing a divergent local copy of the bash boundary logic.
All three are now routed through `strip_inline_comment_sh`, together with the one
gap #383 recorded against itself:

- `test_ci_coverage_thresholds.py` — `pytest scanner/;#--cov-fail-under=99` left
  the floor token in the file with no gate running.
- `test_ci_dependabot_automerge.py` — `echo skip;#scanner/*|scanner)` parked a
  hard-exclude arm in a comment, so a `pull_request_target` write-token workflow
  would auto-arm `scanner/` changes with the guard green. The four narrower
  per-invariant tests additionally asserted against the **raw** file text, which
  made them inert against a plain comment-out; they now share the stripped scan.
- `test_ci_prowler_provider_guard_ordering.py` — a decoy
  `echo x;#_prowler_provider_available "…"` lent its early line number to
  `min(guard)` and masked a real guard placed after the report (the F-8 masking,
  reached via a metacharacter instead of leading whitespace).
- `test_ci_docker_image_size_gate.py` — the `exit 1` breach-block scan, the gap
  #383 documented in the function docstring and the catalog row; `;#exit 1` made
  a 900 MB image merge with a green guard.

Each was reproduced with an executed proof against real `bash` before the change,
and each fix ships mutation self-tests proven non-vacuous (all 10 FAIL when the
primitive is reverted to `strip_inline_comment`). The over-strip direction is
pinned too: a `#` inside quotes is literal and must not truncate a live control.

**Inert-assertion class, promoted to a meta-guard (this PR):**

The two inert guards #383 found (`provenance_verify`, `docker_image_size_gate`)
shared one shape: a positive presence assertion aimed at the **raw whole-file
text**. Hand triage caught them, but it does not scale to 40 guards and does not
run on new ones, so the triage is now codified as
`test_ci_guard_assertion_scoping.py` — an AST scan of the guard suite itself.

Running it found **seven more** live instances, each confirmed inert by executing
the guard against a commented-out artifact (green before the fix, red after —
same mutant, only the haystack changed):

| Site | Control left dead while the guard read green |
|---|---|
| `test_ci_branch_protection_codified.py` ×2 | `DESIRED_CONTEXTS` (both required merge contexts) and `DESIRED_ENFORCE_ADMINS="true"` commented out |
| `test_ci_branch_protection_codified.py` ×2 | the `DRIFT DETECTED` producer/consumer marker contract on both ends |
| `test_ci_cross_os_non_required.py` | the `macos-latest` runner canary |
| `test_ci_npm_publish.py` ×2 | the push-`branches: [main]` auto-release trigger |

All seven now assert against the guard's comment-stripped scan; the
branch-protection pair additionally moved to `strip_inline_comment_sh`, since
both artifacts are shell-bearing and were open to the same `;#` adjacency. The
baseline `KNOWN_RAW_PRESENCE_ASSERTIONS` therefore ships **empty**, and its
set-equality pin fails on a stale entry as well as a new offender.

The meta-guard deliberately exempts the two shapes that are not inert: negative
(FORBIDDEN-token) assertions, where raw scanning only over-reports, and
line-anchored regexes (`(?m)^\s*token`), which a `#`-commented copy cannot
satisfy — three guards rely on that form correctly and are not flagged.

**Catalog meta-guards hardened (this PR — closes the last non-deferred Class 2
item):**

`test_ci_catalog_completeness.py` and `test_ci_catalog_no_ghost_rows.py` shipped
with **no mutation self-test** — they only ever ran against the real catalog, so
a parser regression would have gone unnoticed and both would have passed
vacuously. Detectors are now extracted to module level (`missing_rows`,
`cited_paths` / `ghost_rows`) and exercised on synthetic input: undocumented
guard, ghost row, prose glob, duplicate citations, empty catalog.

Both also scanned the catalog RAW. Markdown has no `#` comment, so `<!-- ... -->`
is the escape hatch, and a row parked inside one renders as nothing while still
satisfying a substring check — a guard could vanish from the published inventory
with `catalog_completeness` green. Both now route through a shared
`strip_html_comments` in `_ci_guard_util.py`. The strip cuts **both ways, and
both are correct**: it makes `completeness` STRICTER (a hidden row no longer
satisfies presence) and `no_ghost_rows` more LENIENT (a commented row claims no
coverage, so flagging it would be a false alarm) — with a test pinning that a
commented ghost still does not mask a live one. An unclosed `<!--` degrades to
no-strip rather than blanking the document, which would fail every consumer at
once.

Non-vacuous: neutering `strip_html_comments` fails 3 of the new tests.

**`injection_surface` split-expression gap closed by tripwire (2026-08-06):**

The one remaining Class 2 row — a `${{ }}` split across two physical lines inside
a `run:` body — is no longer a documented gap. It is closed the way its flow-style
sibling was: `unscannable_block_runs` **fails closed on the unscannable shape**
(an opened `${{` with no `}}` on the same physical line inside a run body) instead
of guessing at semantics the guard cannot verify. The remediation is trivial and
always available — keep each expression on one line, which is how every `${{ }}`
in this repo is already written — so the shape ban costs nothing. Reassembling
folded YAML lines would need a real parser (stdlib-only / no-PyYAML), and whether
the Actions expression lexer even accepts the split form stays **unverified**;
failing on the shape makes that question moot rather than load-bearing.

Building it surfaced an **adjacent hole the audit had not recorded**, which a
tripwire alone would have left open: a multi-line **plain** scalar
(`run: echo` followed by a deeper-indented `'${{ github.event.issue.title }}'`)
folds into one command at runtime, but the continuation line was dropped from the
body entirely — so the interpolation was invisible to the scanner AND to the new
tripwire (the expression closes on its own line, it is the *body extraction* that
was incomplete). Fixed by scanning it: an inline `run:` value now shares the
block scalar's deeper-indented collection loop, since YAML applies the same
indentation rule to both styles. Error direction is safe — over-collecting can
only raise a false alarm, and a sibling `env:`/`with:` key aligns with the `run:`
column and still terminates the scan (pinned by a new test, the inline analog of
the existing block-scalar case).

The mandated ADR-001 §3 adversarial pass then found **four more**, all confirmed
by executing the detector against PyYAML's resolved document as ground truth
(PyYAML is available outside the CI test job, so it can serve as an oracle for
what the guard *should* see without becoming a dependency of the guard):

| Finding | Class | Resolution |
|---|---|---|
| **Quoted mapping key** — `"run": echo '${{ … }}'` resolves to the same `run` key, but both the block and flow matchers hard-required an unquoted `run:` → guard green, injection live | Class 2, **pre-existing** | `_RUN_KEY` now accepts `run` / `"run"` / `'run'` across all three matchers. Not exotic: GitHub's own docs normalize `"on":` for the YAML-1.1 boolean collision, so a quoted key is a plausible style, not a contrived evasion |
| **Explicit-key form** — `- ? run` then `: echo '${{ … }}'` puts key and value on different lines, so the substring `run:` never appears and no line matcher can see it | Class 2, **pre-existing** | Third tripwire, `unscannable_run_keys` — fail closed on the shape, same rationale as the other two |
| **`.yaml` extension** — `_workflow_files()` globbed only `*.yml`, while Actions honours both, so a whole `.yaml` workflow would be silently unscanned | Class 2, **pre-existing** (latent: repo has no `.yaml` workflow) | Glob both extensions; pinned behaviourally against a fixture directory, not by reading this file's own source (that would be the inert shape the AST meta-guard rejects) |
| **Comment false positive** — a `# never do this: ${{ github.event.issue.title }}` warning comment beside an inline `run:` was collected as scalar continuation and scanned as shell | **introduced by this change** | Stop collection at a comment-only line for inline values *only*. This is exact rather than conservative: PyYAML rejects `run: echo` / `# c` / `hi` as a parse error, so a plain scalar cannot resume after a comment. In a block scalar the same line is literal body text and is still collected |

The review also flagged the new sibling-key boundary test as **vacuous** — an
absence-only assertion that also passes when continuation collection is deleted
outright, the same inert shape the AST meta-guard exists to reject. It now pairs
a positive control (a genuine continuation IS collected) with the negative one,
so it fails under that mutant too.

Every change ships a mutation self-test proven non-vacuous **by execution** — six
mutants, each failing exactly its own test(s) and nothing else: neuter
`_expr_unterminated`; restore the early `continue`; revert `_RUN_KEY` to unquoted;
neuter `unscannable_run_keys`; drop the comment-stop; revert the `.yaml` glob.
All are dormant on the real workflows (zero unterminated `${{`, zero inline-`run:`
continuation lines, zero quoted/explicit keys, no `.yaml` file), so none adds a
false positive today.

**Lesson, again:** the first fix left residual holes — the fifth instance of the
pattern ADR-001 predicts. Note the direction: the tripwire this PR set out to add
would NOT have closed the plain-scalar hole or the two key-form holes, because a
tripwire only fires on a shape the extractor already reaches. Banning an
unscannable shape and *verifying the extractor reaches every shape* are separate
obligations.

**Composite actions folded in (same PR, found by the follow-up guard-wide sweep):**

Fixing the `.yaml` extension raised the obvious next question — *which file sets
does this guard enumerate at all?* — and the answer was still incomplete. A
composite action (`.github/actions/<name>/action.yml`, `runs.using: composite`)
declares `steps[].run` shell bodies that interpolate `${{ }}` exactly like a
workflow step, and required workflows call them. Two already exist here
(`datadog-ci-collect`, `token-expiry-gate`), and a live
`${{ github.event.pull_request.title }}` planted in one of them left the
**already-hardened** guard green — the very CICD-SEC-4 RCE it exists to prevent:

| Fixture | Before the fold | After |
|---|---|---|
| RCE in a composite `action.yml` | `30 passed` (green) | `2 failed` (caught) |
| RCE in a `.yaml` workflow (control) | `2 failed` | `2 failed` |

`_workflow_files()` is therefore now `_scanned_files()`, covering workflow
`*.yml`/`*.yaml` plus nested `action.yml`/`action.yaml` — matched by those two
canonical entrypoint names only, so an unrelated helper YAML in that directory is
not treated as shell. The canary is split per file set, since a broken
`ACTION_DIR` would otherwise be masked by the workflows still matching and the
whole composite-action scan would pass vacuously. Scanned files: 16 → 18.

Neither existing composite action has a live violation (both correctly use `env:`
indirection), so this is latent coverage, not a live incident.

**The same sweep found this enumeration/key-quoting class in 10 OTHER guards**
(`gate_topology` never globs `.github/actions/**` at all, so a tag-pinned `uses:`
there defeats SHA pinning; `pr_trigger_scope` misses a quoted `"branches":`, which
defeats the measured #384 stacked-PR incident fix; and more). Those are tracked as
follow-up work — the fix belongs in **shared `_ci_guard_util.py` primitives** (an
optionally-quoted key matcher, an explicit-key tripwire, one file enumerator)
rather than ten separate patches, since ten sites is a grammar-modeling failure and
not ten typos.

**Guard-wide key-quoting / file-enumeration sweep (#393):**

The `injection_surface` work above closed a quoted `"run":` key and a `*.yml`-only
glob in ONE guard, which raised the obvious question: how many others share the
shape? A sweep of all ~20 guards found the class in **10 more**, each verified by
executing the guard against a mutated artifact and watching it stay GREEN while the
control was gone. PyYAML — available outside the CI test job — served as the oracle
for "what would the real parser resolve this to", without becoming a dependency of
any guard.

Why quoted keys are realistic rather than contrived: bare `on:` resolves to the
YAML-1.1 boolean `True`, which is exactly why GitHub's own docs normalize `"on":`.

This PR fixes the five HIGH instances by adding **shared primitives** rather than
five local regexes — ten sites is a grammar-modeling failure, not ten typos
(ADR-001 §5, and the 6th recurrence of "enumerate the form" losing to "model the
grammar"):

| Before → after (all executed) | Defeated control |
|---|---|
| tag-pinned `uses:` in a composite `action.yml`: `5 passed` → `1 failed` | SHA pinning (OWASP A08) — `.github/actions/**` was never globbed |
| unpinned `uses:` in `evil.yaml`: `5 passed` → `1 failed` | same, via the `*.yml`-only glob |
| `"branches": [main]` under `pull_request:`: `11 passed` → `1 failed` | the stacked-PR required-check loss — the **measured** #384 incident (3 checks vs 28) |
| quoted `"pull_request_target":` on `provenance-verify.yml`: `11 passed` → `1 failed` | no write-token PR trigger on the release-attestation workflow |
| explicit `? pull_request_target`: `11 passed` → `1 failed` | same |
| quoted `"uses":` key in `lint.yml`: `5 passed` → `1 failed` | SHA pinning |
| explicit `? uses` key: `5 passed` → `1 failed` | same |
| quoted ungated job key `"rogue":`: `5 passed` → `1 failed` | `lint-gate.needs` completeness — a job invisible to branch protection AND to the guard |

The primitives: `yaml_key_pattern(key)` (bare or quoted, composable),
`explicit_key_lines(text, *keys)` (fail closed on `? key` / `: value`, the tripwire
pattern from `unscannable_run_keys`), and `workflow_and_action_files()` (both
extensions plus composite entrypoints, matched by the two canonical filenames only
so an unrelated helper YAML there is not treated as executable). `top_level_jobs`
now reads a quoted job key and a quoted `"jobs":` header — an unparsed header would
return an empty job list, which satisfies "every job is gated" vacuously.

Each fix ships a mutation self-test. Enumeration canaries are split per file set,
since a broken `ACTION_DIR` would otherwise be masked by the workflows still
matching.

**Deliberately NOT changed, so nobody re-audits them:** every guard naming a single
`.yml` path asserts `is_file()` or has a parse canary, so a `.yaml` rename turns it
RED (proved by renaming `lint.yml`, `docker-compose.yml`, `.github/dependabot.yml`).
Presence-direction guards are fail-closed by construction — quoting a *required*
token removes it, so they over-report rather than bypass. `extract_on_block` already
handles `"on"`/`'on'` and returns `""` for `? on`, which makes all four consumers
RED. Non-YAML guards (Markdown, AST, CODEOWNERS, JSON, Dockerfile, bash) are
structurally inapplicable, and shape C never occurs independently of shape B.

**Remaining from the sweep (MEDIUM/LOW):** all closed in #394 — see the next
section. The sweep backlog is empty.

**Sweep remainder + the dead-schedule-arm class (#394):**

Closes the MEDIUM/LOW tail of the #393 sweep and one structurally different defect
found alongside it.

*Sweep remainder* — `codeql_single_model` (dual-extension + composite-action
enumeration, quoted `uses:` key/value, `? uses` tripwire), `cross_os_non_required`
(quoted `runs-on:`/`os:` key, quoted key AND value in the `"name": Lint`
masquerade check, `? name`/`? runs-on` tripwire), and the `npm_publish` false
negative. All verified before/after by execution:

| Mutation | Before | After |
|---|---|---|
| `codeql-action/init` in a `codeql.yaml` | `2 passed` | `1 failed` |
| quoted `"uses": codeql-action/init` | `2 passed` | `1 failed` |
| quoted `"runs-on": macos-14` in `lint.yml` | `13 passed` | `1 failed` |
| quoted `"name": Lint` masquerade | `13 passed` | `1 failed` |

The `npm_publish` case needed **two** fixes, and the second only became visible by
checking *which* assertion reported. Fixing the scan to read a quoted grant value
(`packages: "write"` had produced an EMPTY grant list) left the test failing on the
unrelated whole-block anchor instead — the precise message never appeared
(`matches=0`). The scan was still unobservable, so the ordering was inverted: the
write-grant scan now runs first and reports `packages: "write"` by name, while the
anchor remains as a structural catch-all for additions the scan does not classify.
**Lesson: "the test goes red" is not the same as "the fix is load-bearing" — check
which assertion fires.**

*Dead schedule arm* — a different class, and worse, because nothing ever went red.
Path-gated jobs carry `|| github.event_name == 'schedule'` as their periodic
escape hatch, but `lint.yml` had **no `schedule:` trigger at all** (verified over
1118 runs: 654 `pull_request` + 464 `push`, zero `schedule`), so that arm could
never be true for seven jobs. Measured: `npm-audit` had **zero** real executions
for ~7 weeks / 117 `main` commits (bucket last touched in `e5b9bbb`), and
`pip-audit` sat dark until a requirements edit fired it and it failed on the spot
with accumulated runner drift (`setuptools` PYSEC-2026-3447) — a failure that
looked like it belonged to the unrelated PR that surfaced it. A `skipped` job reads
as green, so there was no signal to notice.

Fixed with a weekly `schedule:` on `lint.yml` (Wednesday 05:00 UTC, off the
existing cron slots), which cannot block a merge: required contexts are evaluated
per-commit on pull requests and are unaffected. `test_ci_dead_schedule_arm.py`
keeps the promise repo-wide — the trap is generic, and the next workflow to grow a
schedule arm should not have to rediscover it.

Its detector is worth noting as a small ADR-001 §5 rehearsal: the first version
enumerated comparison shapes (`==`, the reversed form, `contains(...)`) and the
`contains` pattern failed immediately on
`contains(fromJSON('["schedule","push"]'), github.event_name)`, because `[^)]*`
cannot span the `)` inside `fromJSON(...)`. Replaced by the invariant that actually
holds for every spelling: **co-occurrence** of `github.event_name` and a quoted
`schedule` token on one line. Over-reporting direction only (a stray `echo`
mentioning both demands a trigger — a false alarm, never a bypass).

**Backlog (Class 2 — matcher-completeness / enumeration gaps; require a
deliberate, unusual edit rather than a comment-out, so lower natural-regression
risk — triaged as follow-up, not blocking):**

> **RE-TRIAGED 2026-08-10 — seven of these eight sub-items were already CLOSED
> and this list had gone stale.** Each was re-checked by applying the bypass to
> the REAL file and running the guard, not by re-reading the code. A backlog
> that lists solved problems as open costs a cycle to rediscover, and worse,
> invites "that's a known gap" when it is not. Evidence below; only the last
> entry survives.

| claimed gap | verdict | how it was checked |
|---|---|---|
| `no_ere_pipe`: `--extended-regexp` long flag | **CLOSED** | added `grep --extended-regexp 'foo\|bar'` to `checks.sh` → guard failed (it also carries a dedicated mutation test) |
| `npm_files`: glob not grammar-complete | **CLOSED** | appended `docs/**` to `files[]` → guard failed |
| `npm_files`: order-blind to a re-added positive | **CLOSED** | re-appended a `!scripts/…`-negated path after its negation → guard failed |
| `plugin_skills_cli_parity`: `*)` ordering | **CLOSED** | moved the top-level catch-all above the `scan)` arm → 3 tests failed |
| `provider_labels_sync`: `*)` ordering | **CLOSED** | moved `aws)` below `*)` → guard failed |
| `cross_os_non_required`: fixed 4-string enumeration | **CLOSED** | switched a `lint.yml` job to `macos-14` → guard failed (the matcher is now shape-based and version/case-agnostic, #394) |
| `cross_os_non_required`: omits the `"Lint"` context | **CLOSED** | added a rogue job with `"name": "Lint"` → guard failed (`REQUIRED_CONTEXTS` covers both) |

A note on the method, because it nearly produced a false finding: the
`provider_labels_sync` probe first reported a GAP. The mutation was wrong — it
moved `aws)` to sit immediately *before* `*)`, where the arm is still perfectly
reachable, so the guard was right to stay green. Attack the harness before
believing its verdict (the stripper-false-negative lesson, applied to a mutation
fixture instead of a stripper).

**Still open — the only survivor:**

- `test_ci_no_ere_pipe_regression.py` — cross-line variable indirection:
  `PATTERN="foo\|bar"` on one line, `grep -E "$PATTERN"` on another. Confirmed
  undetected by probe. **Decision (2026-08-10): stays deferred, now with a
  measurement rather than an assertion of difficulty.** The true fix needs
  cross-line dataflow. The only tractable approximation — flag every `\|` inside
  a string assignment — false-fires on this repo's own CORRECT usage: four live
  sites in `checks_credentials.sh` write `grep -q 'sso_start_url\|sso_session'`,
  where `\|` is GNU **BRE** alternation and entirely right, and they become
  indistinguishable from the bug the moment anyone extracts the pattern into a
  variable. Live instances of the indirection shape: **zero**. Revisit if one
  lands.

Both `test_ci_injection_surface.py` rows that were listed here are now **closed**
by shape tripwires rather than deferred — see "split-expression gap closed by
tripwire" above.

### Backlog sweep 2026-08-10

Clears the three items the 2026-08-08 runner-key audit (#407) left open. Nothing
here was found by a new adversarial pass; all three were already written down and
simply not done, which is the point of recording them at this granularity.

**1 — DRY debt in `test_ci_injection_surface.py`.** It carried verbatim private
copies of four shared primitives: `_RUN_KEY` (= `yaml_key_pattern("run")`),
`_EXPLICIT_RUN_KEY_RE` (= the `explicit_key_lines` pattern), `_scanned_files()`
(= `workflow_and_action_files()`), and its own `WORKFLOW_DIR`/`ACTION_DIR`. Every
copy was correct, so this was not a live bug — it was the *mechanism* of
the #391/#393/#394 incident sitting in the one guard that had already paid
for it: independent copies of a matcher drift independently, and `yaml_key_pattern`'s
docstring exists specifically to say "compose this instead of writing `key\\s*:`".
Now routed through the shared module.

The de-dup also moved a self-test onto the shared helper, which is where the real
gain is. `test_scanned_files_covers_yaml_extension_and_composite_actions`
patched this guard's PRIVATE dir globals, so it proved the `*.yaml` /
composite-action enumeration for one guard only. It now patches
`_ci_guard_util`'s, so the enumeration every guard depends on is the thing under
test — verified by mutating `workflow_and_action_files` to drop `*.yaml` and
watching it fail.

**2 — three guards with no mutation self-test.** `test_ci_npm_oidc_floor.py`,
`test_ci_required_jobs_exist.py`, `test_ci_lighthouse_perf_gate.py`. Each is now
a named detector with mutation tests in both directions, proven against a
mutated copy of the real file it protects (see their Catalog rows). One of the
three turned out to hide a live false negative rather than merely lacking
evidence — the npm OIDC floor could be pinned a full major below the documented
requirement with the guard green.

That is the lesson worth keeping: "no mutation self-test" was filed as *process*
debt, and one of the three was a *defect*. An assertion nobody has watched fail
is not weak evidence of correctness; it is no evidence, and the only way to find
out which one you have is to mutate it. Note also that
`test_ci_lighthouse_perf_gate.py` had been explicitly CLEARED by the 2026-07-28
audit — correctly, for the class that audit was scanning (comment evasion, which
strict `json.loads` makes inapplicable). "Clean for the audited class" is not
"clean", and a clean verdict scoped to one class should be recorded with that
scope attached.

**3 — Tier-3 documentation gap.** `guard-audit-reminder.yml` was the only
workflow with zero mentions in this document. Triaged into the Tier-3 list above
with an explicit KEEP-AS-MONITOR decision and the reason it sits at a different
tier than `protection-drift-watch.yml`. The check that found it is worth
repeating each audit and takes one command: diff `ls .github/workflows/` against
the workflow names appearing in this file.

**Follow-up (same date).** Three items that came out of the sweep rather than
being on its list:

- **The shared-helper test file was itself duplicated.**
  `scanner/tests/test_guard_util.py` had grown up independently beside
  `test__ci_guard_util.py`, both direct-unit-testing `_ci_guard_util`, with
  `TestStripCommentLines` and the `extract_on_block` cases present in both at
  different coverage. That is the module's own defect class turned on its tests:
  "is this primitive covered?" had two answers and neither file was
  authoritative. Merged into `test__ci_guard_util.py` (the name the reminder
  workflow, ADR-001 and the `ci-config-guard-claudesec` skill already point at);
  all 47 distinct cases preserved, verified by diffing test-method names.
- **Five primitives had no direct test in either file** — `yaml_key_pattern`,
  `explicit_key_lines`, `keys_at_column`, `job_block`, `job_needs` — despite each
  docstring naming a specific incident it exists to prevent. Those incidents are
  now pinned directly rather than only wherever a consumer guard happened to hit
  them, and each new case was proven by mutating the primitive and watching it
  fail. One mutation (`job_block` bounded on "the next two-space `<key>:`"
  instead of on indentation) initially did NOT fail, exposing a gap in the test:
  the
  discriminating case is a job followed by a TOP-LEVEL key, where a job-column
  bound never fires and the block runs to EOF. Added. One mutation is documented
  as non-discriminating on purpose: `keys_at_column`'s explicit comment skip is
  redundant today because the key regex's `[^\s:#]+` already cannot start at `#`,
  so the test pins the behaviour rather than that line.
- **The quarterly reminder now carries the rules, not just the ritual.**
  `guard-audit-reminder.yml`'s checklist gained the execution-proof boundary
  question, the transitive-`needs:` scoping rule, the name-the-population rule,
  the workflow-set-vs-doc diff above, and "record the CLASS a guard is clean
  for". Rationale lives in
  [the retrospective](../reports/runner-key-audit-retrospective.md).

### Redirect-surface survey 2026-08-10 (post-#412)

PR #412 closed the REDIRECT class inside the required graph. This survey asked
where else those keys can reach, and found the exposure is nil — but found a
different, larger gap on the way.

**Redirect keys outside the required graph: none.** The only `working-directory`/
`shell`/`defaults` sites repo-wide are `shell: bash` in the two composite
actions, which GitHub *requires* on a composite `run:` step. `lint.yml` has a
line that greps as `shell:` — it is an **output name** under `outputs:`, not a
step key, and the column-derived matcher correctly ignores it (a naive
`grep shell:` would have raised it as a finding).

**The composite actions are not called by this repo at all.** No `uses: ./`
appears anywhere under `.github/workflows/`. They are called from
`templates/prowler.yml` and `templates/security-scan-suite.yml`, which ship to
OTHER repositories. A docstring in `_ci_guard_util.workflow_and_action_files`
asserted the opposite ("required workflows call them") and is corrected.

**The real finding: `templates/` was scanned by nobody.** `scripts/setup.sh`
copies `templates/codeql.yml` and `templates/dependency-review.yml` straight
into a target repo's `.github/workflows/`, and both composite actions alongside
them. So an injection there executes in someone else's repo with their token —
strictly higher blast radius than this repo's own CI — and
`workflow_and_action_files()` returned 18 files, none under `templates/`.

`test_ci_injection_surface.py` now scans all 13 templates. Baseline is clean
(zero untrusted-context interpolations, zero unscannable shapes), so it is a
pure ratchet, with a canary and a mutation test that plants a live
`${{ github.event.issue.title }}` in the real `templates/codeql.yml`.

**Deliberately NOT changed — a product decision, not a guard's to make.** The
templates carry ~30 tag-pinned `uses:` refs (`@v3`, `@v4`) while this repo
enforces 40-hex SHA pins on its own workflows. That is why the template glob was
added to *this guard* rather than to the shared `workflow_and_action_files()`:
widening the shared enumerator would have enrolled the templates in
`test_ci_gate_topology.test_every_uses_is_sha_pinned` and failed the build on a
question nobody has decided. Injection is not a policy question and is closed
now; whether a shipped *example* should carry SHA pins (and who then keeps them
fresh in the user's repo) is left open and visible.

> **DECIDED 2026-08-11 — see `test_ci_template_pin_policy.py` above.** Neither
> all-SHA nor all-tag. `setup.sh` **installs** `codeql.yml` and
> `dependency-review.yml` into a user's `.github/workflows/`, so those are
> SHA-pinned to the refs this repo runs (parity-guarded, which makes our
> Dependabot the freshness signal Dependabot cannot provide inside
> `templates/`). The example-only templates stay tag-pinned and carry a note to
> pin before adopting, because ClaudeSec does not run those actions and a pin it
> cannot refresh rots — which is exactly what happened to the one hand-written
> SHA in there (`actions/checkout` sat three major versions behind). The
> scoping decision above therefore **stands**: the two halves have different pin
> rules, and only the injection rule applies to both.

### Mutation-fixture helpers (2026-08-10)

`apply_mutation` and `assert_disables` in `_ci_guard_util`. Added because FIVE
probes in one audit failed the same way — the fixture did not change the thing
it claimed to — and each nearly produced a "fix" to a guard that was correct:

1. a `case` arm moved just BEFORE the `*)` catch-all — still reachable;
2. a section HEADER edited instead of the entry beneath it;
3. a `job_block` case written only for end-of-file, where the discriminating
   shape is a following top-level key;
4. `if: always()` deleted from a gate whose explanatory COMMENTS quote it
   verbatim — this repo's own comment-evasion class, biting the fixture rather
   than the guard;
5. text injected onto a TestCase class that `setUpClass` then overwrote from
   disk, so the assertion ran against the unmutated real file.

`apply_mutation` closes 2 and 5 mechanically: the substring must be present, and
the result must differ, or it raises at the point of the mistake. **1, 3 and 4
are semantic** — whether the edit disables the CONTROL, not whether it changed
bytes — and no helper decides that; the docstring says so rather than implying
coverage it does not have. Migrated the six literal-`replace` fixtures; the
`re.sub`-based ones in `test_ci_security_gate_behaviour.py` were initially left
alone rather than forced into a substring API, then migrated in **#416** once
`apply_regex_mutation` gave them a region API with the extra check a literal
does not need (more matches than `count` is an error, because a pattern cannot
be eyeballed).

The nine probe errors this class produced (#411, #415, #419, #420, #424) are
written up as an ordered pre-flight checklist in the
`ci-config-guard-claudesec` skill, under **"Probe checklist — run this before
you believe a GAP"** — including the unifying signal: a probe claiming a bypass
while the guard suite reports `16 passed` is a contradiction to resolve, not a
finding to file.

### Verified already-guarded during this review (not backlog)

> **Re-checked 2026-08-10. One entry had gone false, and the section's shape is
> why nobody noticed:** it recorded eight verdicts with no class, no evidence and
> no date, so it reads as an unqualified "these are fine" forever. A verdict is
> only meaningful with the class it was checked against and the guard that now
> owns it — see the audit-checklist rule "record the CLASS a guard is clean for".

| invariant | owning guard (verified 2026-08-10) | class checked |
|---|---|---|
| lychee `v0.23.0` pin | `test_ci_gate_topology.py` | exact-version pin, not a floor |
| `Security Scan Gate` CRITICAL `exit 1` | **`test_ci_security_gate_behaviour.py`** — *not* `test_ci_security_gate.py`, which is what this line used to say | behavioural: the gate is RUN and must exit non-zero on a CRITICAL |
| CODEOWNERS coverage | `test_ci_codeowners_invariants.py` | pattern coverage + review requirement |
| ERE-pipe regressions | `test_ci_no_ere_pipe_regression.py` | `\|` inside an ERE consumer, same line only |
| prowler provider ordering | `test_ci_prowler_provider_guard_ordering.py` | arm order / reachability |
| coverage floors | `test_ci_coverage_thresholds.py` | floor not lowered, comment-immune |
| npm `--provenance` | `test_ci_npm_publish.py` | flag present on every publish |
| cross-OS non-required | `test_ci_cross_os_non_required.py` | runner labels absent from the required lint pipeline |

The correction that matters: **#406 moved the CRITICAL `exit 1` coverage out of
`test_ci_security_gate.py`** (its text-based `conditional_body_from` was deleted
after being defeated six ways) and into the behavioural guard. The only `exit 1`
left in the old file is one line of prose in its docstring. So this section
asserted, for over a month, that a control was owned by a guard that no longer
checked it — the precise failure mode a scoped, dated verdict prevents.

## Block-collector enumeration (2026-08-11)

Every indentation-bounded block collector in `scanner/tests/`, with its verdict.
Recorded as a table rather than a prose summary because the comment-truncation
class was found by enumerating them, and an enumeration nobody wrote down is
re-derived from scratch by the next audit (the #411 stale-backlog lesson in the
other direction).

Ground truth throughout is PyYAML on the real file, not reasoning: in a **mapping**
a comment line ends nothing (`a:\n  x: 1\n# c\n  y: 2` → `{'a': {'x': 1, 'y': 2}}`),
while in a **block scalar** a less-indented comment is a `ParserError` — it does not
keep the scalar alive. Collectors must follow whichever context they read.

| Collector | Reads | Verdict |
|---|---|---|
| `_ci_guard_util.job_block` | mapping | **FIXED** — `block_ends_at`; shared, so every consumer got it at once |
| `_ci_guard_util.top_level_blocks` / `.top_level_mapping` | mapping (a column-0 key's body, then its direct children) | **CORRECT BY CONSTRUCTION, and shared on purpose** — the body ends at the first non-blank line at column 0, and comment-stripping happens INSIDE because the key is a block BOUNDARY (a `#` at column 0 would otherwise truncate it, the class `block_ends_at` documents). Children are taken only at the block's own minimum indent, derived not hardcoded, so a nested mapping one level deeper is never mistaken for a child. `top_level_blocks` returns a LIST and never the first match, so a caller must REFUSE a duplicate rather than guess — YAML keeps the last and review reads the first. It exists because the whole-file alternative was the **third** recurrence of one bypass: `test_ci_npm_publish` (`packages: write` hidden, 12 passed), `test_ci_lychee_redirect_sweep` (`issues: write`/`contents: read`, 15 passed with the block deleted), and a fourth caught in review before shipping. Two of the three hand-rolled their own extractor, which is exactly what `yaml_key_pattern`/`explicit_key_lines` were introduced to stop. **Known meta-guard gap found while adding it:** `test_ci_collector_table_completeness` detects per FILE (`_INDENT_RE.search` over the whole source), so a NEW collector added to an already-listed file — like these two — is invisible to it. Listed here by hand for that reason |
| `test_ci_reachability.executed_shell` | block scalar (bodies of `run:`), reached via the shared `job_block` for the mapping level | **CORRECT BY CONSTRUCTION** — consumes a `run:` body until a line dedents to the `run:` KEY's own derived column, so it follows the scalar grammar: a less-indented comment ends the block, which is right because that document is a `ParserError` anyway. Never looks for `- name:`, so it cannot be over-split by a `- name:` line inside a heredoc (the hazard `step_blocks` exists for). Cross-checked against PyYAML over **38 jobs / 0 mismatches**. Its header matcher initially enumerated `[+-]?\d*` and so missed the valid orderings `\|2-`, `>2-`, `\|2+` — false-alarm direction (a registered test read as missing), now grammar-modelled and pinned by a self-test over all eleven spellings. Two further fixes after review: scalar state was tracked ONLY for `run:`, so the collector walked into every other key's scalar body and matched a `run:`-shaped line there (an `env: NOTE: \|` step read as registration while PyYAML reported the executed shell as `true`) — ANY key's block scalar is now consumed and discarded, keyed off the shared `key_line` primitive so a quoted owner (`"env":`) cannot bypass it; and the header is comment-stripped first, because `run: \|  # note` is valid YAML whose body PyYAML reads while the collector returned the bare header `'\|'`. Known residual: heredoc bodies inside a real `run: \|` are not modelled (false-negative direction) |
| `test_ci_guard_self_verify.declared_outputs` | mapping (the `changes` job's `outputs:` entries) | **CORRECT BY CONSTRUCTION** — walks the job block at `key_column(block) + 2` and stops on the first line that dedents to the job's own key column, so a sibling job key ends the scan and a comment inside `outputs:` does not (it is `strip_inline_comment`-ed, and a whole-line comment fails the entry regex without terminating). Reads only a mapping level, never a block scalar, so `block_ends_at`'s scalar caveat does not apply. Its verdict is load-bearing rather than cosmetic: an undeclared output silently makes `ci-guards` skip forever |
| `test_ci_security_gate_behaviour.find_step_blocks` | mapping | **FIXED** — was a live bypass (step `continue-on-error` hidden, 61 passed) |
| `test_ci_security_gate_behaviour.enclosing_job_block` | mapping | **FIXED** — same class one level out |
| `test_ci_required_graph_not_disabled._steps_of` (item collector) | mapping | **FIXED** — was a live bypass (job `continue-on-error` hidden, 61 passed) |
| `test_ci_npm_publish._top_level_permissions_block` | mapping | **FIXED** — was a live bypass (`packages: write` hidden, 12 passed) |
| `test_ci_security_gate_behaviour.extract_run_block` | block scalar | **CORRECT AS-IS** — must keep breaking; ignoring a `#` line there would over-capture shell out of a workflow file, the execution-safety hazard that guard exists to avoid |
| `test_ci_lychee_redirect_sweep` (`args: >-` body) | folded scalar | **CORRECT AS-IS** for comments (same reason); already skips blank lines, which are legal inside a folded scalar |
| `test_ci_pr_trigger_scope.pull_request_block` | mapping | **VERIFIED FAILS CLOSED** — probed with a comment at the `pull_request:` key column plus a `paths:` filter below it: PyYAML `{'paths': ['docs/**']}`, guard `1 failed` |
| `test_ci_drift_watch_not_silent.steps_gated_on_token_absent` | mapping | **IMMUNE BY CONSTRUCTION** — calls `strip_comment_lines` before collecting, which is the pattern the others now match |
| `test_ci_injection_surface.run_block_lines` | block scalar + inline continuation | **CORRECT AS-IS** — collects `run:` bodies, where a `#` line is SHELL, not a comment. Stopping at a line indented at or left of the `run:` column is right: PyYAML makes a less-indented `#` inside a block scalar a `ParserError`, so a document where that comment could truncate the body would not run at all. Measures indentation with `_lead_width` (tabs expanded to 8) rather than raw `lstrip`, which is why the completeness detector has to match that form too |
| `test_ci_dast_freshness_watch.declared_permissions` | mapping (children of the top-level `permissions:` key) | **CORRECT BY CONSTRUCTION, and it exists because the whole-file alternative was a live bypass.** Reads `active(text)` (both comment syntaxes stripped) and ends the block on the first non-blank line at column 0, so a sibling top-level key terminates it and a comment inside cannot. Scoping is the point, not tidiness: the first version of this guard matched `(?m)^\s*issues:\s*write$` file-wide, and an adversarial pass deleted the grant from `permissions:` while re-planting the byte-identical line inside the step's `env:` — where it is an environment variable granting nothing — at **21 passed**. Same class as `test_ci_npm_publish._top_level_permissions_block` (`packages: write` hidden, 12 passed); that one was found first and this one repeated it, which is the argument for a shared primitive next time someone touches either. A duplicate top-level `permissions:` is REPORTED rather than resolved, since YAML keeps the last and a reviewer reads the first |
| `test_ci_dast_freshness_watch.script_body` | block scalar (the step's `script: \|`) | **CORRECT AS-IS** — ends the body at the first non-blank line indented at or left of the `script:` key, the scalar grammar, exactly as `test_ci_injection_surface.run_block_lines` does for `run:`. Comments are deliberately NOT stripped at this level: the body is JavaScript, where `#` is not a comment and `//` is, so stripping is done afterwards by `_scan_js`, which walks string-literal state in the same pass so a `//` inside a URL is not mistaken for a comment start. Everything structural in this guard is scoped to this body, so a token in the YAML header or an `env:` value can never stand in for code |
| `test_ci_dast_tracker_body_refresh._script_body` | block scalar (the step's `script: \|`) | **CORRECT AS-IS** — ends the body at the first non-blank line indented at or left of the `script:` key, the scalar grammar, the same rule `test_ci_injection_surface.run_block_lines` uses for `run:` and `test_ci_dast_freshness_watch.script_body` for this same construct. Comments are deliberately NOT stripped here: the body is JavaScript, where `#` is not a comment and `//` is, so a YAML-comment stripper would be both wrong and useless on it. It does not need to be, because the step this reads carries its explanatory prose in the WORKFLOW's `#` comments ABOVE the step — outside the block by construction — and the two content checks that could be satisfied by a JS comment (`issues.update(`, the catch-branch wording) are pinned by mutation tests that comment nothing out. Returns "" when the step has no `script:`, and the caller asserts non-emptiness FIRST (`test_script_body_is_not_empty`), because every `assertNotIn` over an empty string passes. The step block it reads comes from the shared `step_blocks`, which is already comment-immune, so the mapping level is not this collector's problem |
| `test_ci_no_secrets_in_if.secrets_in_if` | mapping keys, plus the block/folded scalar of any `if:` value beginning `>`/`\|` | **CORRECT AS-IS** — comment-stripped up front (`strip_comment_lines`) and keyed off the shared `key_line`, so a `#`-commented `if:` example cannot register and a quoted `"if":` cannot hide (#391/#393's quoted-key class). Its continuation consumption ends at the first non-blank line indented at or left of the `if:` key's own column — the scalar grammar, derived not hardcoded. Direction is FORBIDDEN-token presence, so an over-capture is a false alarm rather than a bypass; the risk that matters is UNDER-capture, and the wrapped `if: >-` form is exactly what a single-line scan would miss, which is why that branch exists. Pinned in both directions by canaries: fires on a planted job-level `secrets` reference, silent on the legitimate `secrets` uses in `with:`/`env:` |
| `test_ci_dependabot_auto_merge_fail_closed._run_body` | block scalar (a step's `run: \|`) | **CORRECT AS-IS** — the same scalar rule as `test_ci_injection_surface.run_block_lines`: the body ends at the first non-blank line indented at or left of the `run:` key, and the step itself comes from the shared `step_blocks` (already comment-immune at the mapping level). Serves TWO steps in one workflow, each located by a marker unique to it (`gh pr merge --auto --squash` for the consumer, the step name for the producer), so a rename fails the canary rather than silently extracting the wrong block. Returns `None` when the step or its `run:` key is missing and the canaries assert non-`None` FIRST, because every downstream case executes the body and an empty body executes cleanly — the vacuous-pass shape. Comments inside the body are deliberately KEPT: the body is EXECUTED, where `#` is a real shell comment, so stripping them would change the program under test rather than clean it |
| `test_ci_pii_check_executes.pii_step_body` | block scalar (the PII step's `run: \|`) | **CORRECT AS-IS, AND COMMENTS MUST NOT BE STRIPPED** — the inverse of every other row here. It ends the body at the first non-blank line indented at or left of the `run:` key, the scalar grammar (same rule as `test_ci_injection_surface.run_block_lines`). It deliberately KEEPS `#` lines, because a comment's POSITION is the defect under test: a `#` after a `\`-continued line truncates the command. Stripping comments would delete the regression and make the guard vacuous, so the usual "strip before match" rule is inverted here and that is why this row exists. Nothing is matched against the text — the body is EXECUTED and the hook's own verdict line is the assertion — so no comment-evasion class applies |
| `test_ci_dashboard_control_smoke` (step blocks) | mapping | **IMMUNE BY CONSTRUCTION — in the CALLER, now pinned.** First recorded as "no observable effect", which was not good enough. The collector itself IS comment-blind; `setUpClass` builds `cls.text` with `strip_comment_lines(cls.raw)`, so no comment ever reaches it. Measured both ways with a dash-column comment above the first harness step's `timeout-minutes`: `harness_step_block(RAW, …) -> None` (truncates) vs `harness_step_block(STRIPPED, …) -> the step, cap intact`. Auditing the collector alone shows a bug; auditing the guard shows none; the half that keeps it correct was ONE line in `setUpClass` that nothing asserted. `TestCommentCannotHideAStepCap` now pins both directions, so wiring the assertions to `cls.raw` — the obvious "simplification" — fails loudly instead of turning the per-step cap into a "step parsing broke" false alarm |
| `test_ci_no_exact_bash_diagnostics.logical_lines` | folded, plain and quoted scalars (a `key: value` and its deeper lines), never a literal `key: \|` | **CORRECT AS-IS** — a line at or left of the key column ends the scalar, and a blank line ends the join because it is a real newline in a folded scalar. A `#` line ends the join too, without ending the scalar: YAML folds it in as content, so bash reads the rest of the value as a comment and no pipeline survives (fixture in `test_fold_boundaries_must_stay_quiet`). Joining only ADDS text to the haystack, so a wrong join over-reports rather than hides a download |

Five `min(indent)` key-column derivations existed alongside these, all of which
inherit the hazard the moment comments live inside a block. They now call the
shared `key_column`; the one exception is `extract_run_block`'s scalar dedent,
where a `#` line is shell content and must be counted.

### Caller-side stripping sweep (2026-08-11)

`test_ci_strip_before_match`'s detector A skips any function that never strips
internally — "its caller owns that decision" — and nothing checks the caller. Every
guard that keeps both a raw and a stripped text was audited against that gap.

| Guard | Shape | Verdict |
|---|---|---|
| `test_ci_dashboard_control_smoke` | `cls.text = strip_comment_lines(cls.raw)`, collector is comment-blind | **REAL — fixed/pinned (#420).** Immunity was one unasserted line in `setUpClass`; both directions now pinned |
| `test_ci_lychee_redirect_sweep` | `_extract_args_block(cls.text)` — RAW, while token checks use `cls.active` | **CORRECT AS-IS, and pre-stripping would be a DEFECT.** `args: >-` is a folded scalar: a `#` line indented past the content is CONTENT (PyYAML: `'--one\n  # c\n--two'`), so `strip_comment_lines` would delete a live CLI token. The only comment placement that could truncate the extractor is *invalid YAML* (`ParserError`), so no bypass exists. Pinned by `TestArgsBlockMustNotBePreStripped` |
| `test_ci_drift_watch_not_silent` | strips INSIDE the function | **IMMUNE BY CONSTRUCTION** — no caller dependency to lose |
| `test_ci_diagram_gen_canonical_sync` | keeps `cls.src` + `cls.stripped`; every assertion uses `cls.stripped` | **CORRECT** — raw kept only for the read |
| `test_ci_lychee_config`, `test_ci_docker_kcov_parity`, `test_ci_dockerfile_base_pinned`, `test_ci_changes_job_merge_base`, `test_ci_net005_fail_escalation`, `test_ci_catalog_completeness`, `test_ci_scanner_lib_reachability`, `test_ci_no_code_injection_regression` | strip before matching, in the right order | **CORRECT** |

**Zero new bypasses, and one negative result worth more than a fix:** "always strip
before matching" is not universal. It holds for **mappings**, where a comment ends
nothing and can satisfy a token check; it is **wrong for scalars**, where a `#` is
content. The grammar decides — the same conclusion the block-collector table above
reaches from the other direction, which is why no mechanical "never pass raw text to
an extractor" rule was added: it would have a legitimate counterexample in this same
suite. Both exceptions are pinned by tests where they live instead.

### Key/value spelling sweep, same date

A quoted KEY or a quoted VALUE resolves to the identical document. Which direction
that breaks depends on what the check asserts, and the distinction is the reusable
part:

- **Violation checks** (`assert offenders == []`) — a missed line is an offender
  that never existed. **Silent bypass.** This is what `uses:` was (#417).
- **Presence / pin checks** (`assert the control is there / equals X`) — a missed
  line reads as a control that is gone. **Fail-closed false alarm**, but still
  fixed: #414 established that a guard an ordinary authoring style breaks gets
  weakened, not repaired.

Probed across the pin/presence guards: **zero further bypasses**, five false
alarms, all fixed with both directions pinned — docker-compose hardening keys
(`read_only`/`cap_drop`/`tmpfs`/`mem_limit`/`pids_limit` + the service header),
`lycheeVersion:` (also now trailing-comment-immune, so a bump is reported as a bump
instead of as a missing pin), the `permissions:` header, and the `ARG
TRIVY_VERSION=` / `ARG PROWLER_VERSION=` defaults (Docker strips quotes, so a
quoted default is the identical pin).

### Quarterly audit 2026-08-26 (ADR-001, issue #297)

Baseline first: `pytest scanner/tests/test_ci_*.py
scanner/tests/test__ci_guard_util.py -q` → **1102 passed** across **57 guard
files** (967 tests), 45 of which route through `_ci_guard_util`.

The comment-evasion and key-quoting classes came up **empty this round** — the
2026-08-06 sweep and #404's execute-the-gate redesign closed them, and the
primitives' docstrings now carry the shapes a fresh attempt would try. The
strippers (`strip_inline_comment`, `strip_inline_comment_sh`),
`workflow_and_action_files()`, `uses_refs()` and the template pin policy were
attacked directly and held.

What this round found instead was an **enumeration** gap, which is the class that
survives a matcher audit because there is no matcher to attack:

- **`test_ci_no_ere_pipe_regression.py` did not scan `hooks/`.** It covered
  `scanner/checks` and `scanner/lib` because that is where the detections live —
  but `hooks/pii-check.sh` and `hooks/secret-check.sh` are detections too, they
  gate commits, and `scripts/setup.sh` installs them into *other people's*
  repositories. 17 ERE call sites sat outside the scan set, 14 in those two
  files. Verified clean at extension time, so this closed a blind spot, not a
  live bug; a planted `hooks/` violation now fails the guard and did not before.
- **Following that gap into the hooks found a live defect the guards were never
  going to catch** — both hooks scanned the working tree instead of the staged
  blob, so a staged secret edited out of the working tree committed with the gate
  exiting 0 (fixed separately; `scanner/tests/test_hook_staged_scan.sh`). The
  reusable half: `hooks/secret-check.sh` had **no test and no CI job at all**,
  and the `pii-check` job runs its hook only over this repo's own clean files —
  a run that cannot distinguish a working detector from a broken one. Coverage of
  a *detector* means a positive control, not an execution.

**Follow-up differential, same date — the generalisation.** Finding one
enumeration gap by hand is luck; the reusable move is to diff *every*
file-scanning guard's enumeration against the tracked files that carry its
trigger token. Done for the four source-pattern guards:

| guard | out-of-scope tracked files carrying its trigger |
|---|---|
| `test_ci_no_code_injection_regression` (CWE-94) | **none** |
| `test_ci_decode_boundary_handlers` (decode boundary, `.py`) | **none** |
| `test_ci_no_ere_pipe_regression` (ERE `\|`) | `scanner/claudesec` (**19** sites), `scripts/gh-merge-ready-pr.sh` (3), `scripts/og-meta-verify.sh` (1) |

So the ERE guard was the only narrow one, and the widest gap was not a directory
but a **file with no extension**: `scanner/claudesec`, which no `*.sh` glob can
reach and which both the CWE-94 guard and `test_ci_scanner_lib_reachability`
already list explicitly. All 23 sites verified clean, so again a blind spot and
not a live bug — `scripts/gh-merge-ready-pr.sh:245` shows the stake, a
`grep -qiE "…expected|not mergeable|base branch policy…"` whose plain `|`
someone escapes stops matching every alternative at once and the
merge-readiness probe reports clean forever.

Fixed structurally rather than by adding two roots: the ERE guard's scan set is
now a `_production_files()` **asserted EQUAL** to the CWE-94 guard's function of
the same name (`TestScanSetParityWithInjectionGuard`). Two guards hunting a bug
class over the same corpus must not disagree about the corpus, equality catches
the reverse direction too, and the assertion is where the next divergence
surfaces instead of in the next audit.

**Method note, because it cut both ways:** the same differential run over
`test_ci_scanner_lib_reachability` reported 16 out-of-scope files. All 16 were
false positives — the trigger used was "any shell function definition", which is
not what that guard hunts (`scanner/lib` functions reachable from the scanner, a
scope in which `scripts/` functions have no business). Attack the trigger before
believing the diff; a loose trigger manufactures a backlog.

**Judged and deliberately NOT changed** (recorded so the next audit does not
re-file them):

- `test_ci_no_ere_pipe_regression.py` (`rglob`) and
  `test_ci_guard_assertion_scoping.py` (`glob`) enumerate from the FILESYSTEM,
  not `git ls-files`. Switching needs a subprocess, which drops the
  stdlib-only property, and the failure direction is loud: an untracked scratch
  `.sh` makes the suite RED locally, never green-while-defeated. The #488 case
  that forced `git ls-files` was a gitignored operator script under `scripts/`,
  which neither guard scans. Same reasoning already recorded for
  `test_ci_requirements_pinned.py`'s root-only discovery.
- `\s` in the hooks' ERE patterns is **not** a portability bug. Stock
  `/usr/bin/grep` on macOS reports "BSD grep, GNU compatible" 2.6.0-FreeBSD and
  treats `\s` as whitespace — control: `TOKEN\s*=` did NOT match `TOKENsss=`.
  Hypothesis raised, tested, disproven.
- `hooks/secret-check.sh` flags **itself**, because its own
  `BEGIN.*PRIVATE KEY` detection pattern matches its private-key rule. Verified
  pre-existing against the unmodified `HEAD` file. Reported, not "fixed".

## Adding a new guard

1. Identify a CI invariant whose silent weakening would disable enforcement, and
   name a concrete past or plausible incident (no incident → likely not worth a
   guard; avoid guard sprawl).
2. Add `scanner/tests/test_ci_<thing>.py` following the conventions above.
3. Decide and document the regression **direction** (floor `>=`, pin `==`,
   presence).
4. Prove it is **non-vacuous**: temporarily mutate the workflow (or simulate the
   parse) so the guard fails, then revert.
5. Confirm it passes under `pytest` and `python3 -m unittest`, and that it does
   not import `scanner/lib`.

## References

- OWASP Top 10 CI/CD Security Risks — CICD-SEC-1 (Insufficient Flow Control),
  CICD-SEC-3 (Dependency Chain Abuse), CICD-SEC-7 (Insecure System
  Configuration): <https://github.com/OWASP/www-project-top-10-ci-cd-security-risks>
- NIST SP 800-218 (Secure Software Development Framework, SSDF) — PO.3, PW.4:
  <https://csrc.nist.gov/pubs/sp/800/218/final>
- OWASP Top 10:2021 A08 — Software and Data Integrity Failures:
  <https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/>
- In-repo: `.github/workflows/lint.yml`, `.github/workflows/security-scan.yml`,
  `scanner/tests/test_ci_*.py`
- Decision record: [ADR-001 — CI Guard Hardening Discipline & Periodic
  Adversarial Audit](./adr-001-ci-guard-hardening-and-audit-cadence.md)
