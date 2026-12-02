"""
Shared text-scanning helpers for the `test_ci_*.py` CI config regression guards,
plus the two dashboard source guards (`test_dashboard_no_inline_handlers.py`,
`test_dashboard_style_nonce.py`) which share this module's comment strippers and
the canonical `dashboard_source_files()` enumeration.

WHY THIS FILE EXISTS
--------------------
The guards harden the same false-negative classes the same way: drop `#`
comment lines before a token-presence check (so a token surviving only in a
comment cannot satisfy an invariant), join backslash line-continuations (so a
wrapped instruction is still seen as one command), and locate a workflow's
top-level `on:` trigger block (handling flow-style and quoted keys). Those
primitives were introduced independently — `_strip_comment_lines` /
`_extract_on_block` (branch-protection), `_non_comment_lines` (dependabot),
`_active_text` (prowler), `_no_comments` (dockerfile) — with divergent
implementations. This module is the single canonical home so the hardening stays
consistent across guards and future guards can reuse it.

CONSTRAINTS (same as every guard)
---------------------------------
- **stdlib-only** — no PyYAML, no third-party imports.
- **Not `scanner/lib`** — lives under `scanner/tests/`, so it never touches the
  99% `scanner/lib` coverage gate.
- **Not collected / not catalogued** — the leading underscore and absence of a
  `test_` prefix keep pytest from collecting it, and it does not match the
  `test_ci_*.py` glob the catalog meta-guards enforce (so it needs no Catalog
  row).

IMPORT CONTRACT (dual-runner)
-----------------------------
Guards put their own directory on `sys.path` and import this as a top-level
module, which works under BOTH pytest (prepend import mode) and
`python3 -m unittest scanner.tests.<mod>` (namespace-package import from repo
root):

    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _ci_guard_util import strip_comment_lines, extract_on_block
"""

import json
import bisect
import re
import subprocess
import tomllib
from glob import glob
from pathlib import Path
from typing import NamedTuple

# scanner/tests/this_file -> parents[2] == repo root
REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
ACTION_DIR = REPO_ROOT / ".github" / "actions"
PROTECTION_SCRIPT = REPO_ROOT / "scripts" / "sync-repo-protection.sh"
GUARD_INVENTORY = REPO_ROOT / "docs" / "devsecops" / "ci-guard-inventory.toml"


def guard_inventory() -> dict:
    """The machine-readable guard inventory, parsed.

    `tomllib` is stdlib from 3.11 and the `ci-guards` job pins 3.11 and installs
    nothing, so this keeps that job package-free — the constraint that ruled out
    deriving the reduction from a renderer.

    Reads BINARY (`rb`), which `tomllib.load` requires and which also sidesteps
    the locale-dependent-default-encoding class: TOML is UTF-8 by spec, and the
    parser enforces it rather than inheriting whatever the runner's locale says.

    Missing file is a hard error, not an empty dict. Every consumer compares a
    set against this, so an empty inventory would make "no guard is missing"
    trivially true — the vacuous pass this whole file exists to refuse."""
    if not GUARD_INVENTORY.is_file():
        raise RuntimeError(
            f"guard inventory not found at {GUARD_INVENTORY} — the guards that "
            "compare against it cannot pass vacuously, so this is fatal"
        )
    with GUARD_INVENTORY.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            # Fails closed either way, but an unhandled decode error surfaced as
            # 18 opaque tracebacks across the consuming guards. A verdict
            # belongs where a traceback was — the same complaint this file's
            # `tracked_guards` docstring makes about `FileNotFoundError`.
            raise RuntimeError(
                f"guard inventory at {GUARD_INVENTORY} is not readable TOML: "
                f"{exc}. It is the authority for which guards exist, so this is "
                "fatal rather than an empty inventory"
            ) from exc
    for table, key in (("catalog", "guards"), ("block_collectors", "modules")):
        if key not in data.get(table, {}):
            raise RuntimeError(
                f"guard inventory at {GUARD_INVENTORY} is missing "
                f"`[{table}].{key}`. A KeyError here reached the consuming "
                "guards as 13 errors with no statement of what was wrong"
            )
    return data


def yaml_key_pattern(key: str) -> str:
    """A regex FRAGMENT matching a YAML mapping key `key` bare OR quoted.

    `"uses": x` and `'uses': x` resolve to the identical document as `uses: x`
    (verified against PyYAML), so a matcher that hard-requires the bare form is
    bypassable by a *standard* authoring style — not a contrived evasion. The
    ecosystem proves it: bare `on:` resolves to the YAML-1.1 boolean `True`, which
    is exactly why GitHub's own docs normalize `"on":`.

    A guard-wide sweep (2026-08-06) found EIGHT guards blind to this in matchers
    for `uses:`, `branches:`, `pull_request_target:`, `runs-on:`, `name:` and job
    keys — each verified green while its control was gone. Compose this fragment
    instead of writing `key\\s*:` so the ninth guard cannot repeat it.

    Returns a non-capturing group, safe to embed in a larger pattern."""
    k = re.escape(key)
    return rf'(?:{k}|"{k}"|\'{k}\')'


_EXPLICIT_KEY_RE_CACHE = {}


def explicit_key_lines(text: str, *keys: str) -> list:
    """Stripped lines where one of `keys` is declared with YAML's EXPLICIT-key
    form (`? key` on one line, `: value` on the next).

    That form yields the same mapping key while the substring `key:` never appears
    anywhere, so no line matcher can reach the value — it is *unscannable*, not
    merely unmatched. Guards therefore FAIL CLOSED on the shape (the tripwire
    pattern established by `unscannable_run_keys` in
    `test_ci_injection_surface.py`, ADR-001 §5: prefer a rule complete by
    construction over an incomplete reassembler). Remediation is always available
    and trivial — write the ordinary `key: value` form.

    Matches `? key`, `? "key"`, `? key  # comment`, and the single-line
    `? key : value`."""
    out = []
    for key in keys:
        pat = _EXPLICIT_KEY_RE_CACHE.get(key)
        if pat is None:
            pat = re.compile(
                rf"^\s*(?:-\s+)?\?\s*{yaml_key_pattern(key)}\s*(?::|$|#)"
            )
            _EXPLICIT_KEY_RE_CACHE[key] = pat
        out += [ln.strip() for ln in text.splitlines() if pat.match(ln)]
    return out


def workflow_and_action_files(root: Path | None = None) -> list:
    """Every file whose contents GitHub Actions executes as a workflow or a
    composite action, sorted.

    Two enumeration gaps, both SILENT (a whole file simply never scanned, so the
    guard passed vacuously over it) and both found by adversarial review:

    - Actions honours `.yaml` as well as `.yml`, so an `evil.yaml` workflow was
      invisible to every guard globbing `*.yml`.
    - `.github/actions/<name>/action.yml` (`runs.using: composite`) carries
      `steps[].uses` and `steps[].run` exactly like a workflow — yet no guard
      globbed that directory at all. (They are called from `templates/`, which
      ships to user repos, NOT from this repo's own workflows; an earlier version
      of this docstring claimed the latter and was wrong — verified 2026-08-10:
      no `uses: ./` appears anywhere under `.github/workflows/`.) A
      tag-pinned `uses:` planted there defeated the SHA-pin check with the suite
      green.

    Composite actions are matched by their two canonical entrypoint names only
    (the names Actions resolves), so an unrelated helper YAML in that directory is
    not mistaken for executable workflow content."""
    workflow_dir = WORKFLOW_DIR if root is None else root / ".github" / "workflows"
    action_dir = ACTION_DIR if root is None else root / ".github" / "actions"
    out = []
    for name in ("*.yml", "*.yaml"):
        out += glob(str(workflow_dir / name))
    for name in ("action.yml", "action.yaml"):
        out += glob(str(action_dir / "**" / name), recursive=True)
    return sorted(out)


# Globs covering every source that contributes markup to the two CSP'd dashboard
# pages. Matched against `git ls-files`, so a pattern that stops matching shows up
# as a shrinking file count rather than as silence.
DASHBOARD_SOURCE_GLOBS = (
    "scanner/lib/dashboard*.html",
    "scanner/lib/dashboard*.py",
    "scanner/lib/dashboard_*.py",
    "claudesec-asset-dashboard.html",
)


def tracked_files() -> list:
    """Repo-relative paths of every git-TRACKED file.

    Tracked, NOT the filesystem. A gitignored or untracked local file is not what
    CI builds from, so scanning the filesystem makes a guard's verdict depend on
    the machine it runs on — the asymmetry that produced a red CI over a green
    local run when `docs/architecture/*.svg` (gitignored) flipped the dashboard's
    arch-diagram render branch.

    Raises rather than returning `[]` when git is unavailable: an empty list makes
    every downstream scan pass vacuously, and a guard that cannot enumerate its
    inputs must fail loudly, not quietly agree.
    """
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in out.stdout.splitlines() if line]


def dashboard_source_files() -> list:
    """Tracked sources that emit dashboard markup, de-duplicated and sorted.

    CANONICAL HOME — do not re-glob this per guard. Two guards need the same set
    (`test_dashboard_no_inline_handlers.py` for dead `on*=` handlers,
    `test_dashboard_style_nonce.py` for un-nonced `<style>` tags), and the first
    of them carried a HAND-WRITTEN list of eleven paths that was missing twelve
    files, including `dashboard_html_network.py` and `dashboard_html_helpers.py`
    (both plainly emit markup) and `dashboard_template.py` — which held a real
    un-nonced `<style>` that CI caught and that guard could not see. Measured
    2026-08-27: the glob is a strict superset, 11 -> 23 files, nothing dropped.

    A list is a thing to forget; a glob is a thing to widen.
    """
    tracked = tracked_files()
    hits = set()
    for pattern in DASHBOARD_SOURCE_GLOBS:
        hits.update(p for p in tracked if Path(p).match(pattern))
    return sorted(hits)


# `uses:` bare OR quoted, with an optionally QUOTED VALUE.
_USES_LINE_RE = re.compile(
    rf"""^\s*-?\s*{yaml_key_pattern('uses')}\s*:\s*['"]?(?P<ref>[^\s#'"]+)"""
)


def uses_refs(text: str) -> list:
    """`(lineno, ref)` for every `uses:` value in `text`, comment-immune.

    Canonical home for the action-ref matcher, which has now been fixed in three
    directions and must not exist twice:

    - the KEY may be quoted (`- "uses": …`) — the 2026-08-06 sweep, #391/#393;
    - there may be whitespace before the colon (`uses : …`), the shape pinned in
      `test_ci_security_gate_behaviour`;
    - the VALUE may be quoted (`uses: "actions/checkout@main"`) — found
      2026-08-11 while deciding the template pin policy, and it was live. The
      previous matcher's value class excluded `'` and `"` with no leading-quote
      allowance, so a quoted scalar produced NO MATCH AT ALL and the ref was not
      merely unpinned but invisible. Measured on the real `lint.yml`: replacing
      the `actions/checkout` SHA with `uses: "actions/checkout@main"` — a mutable
      BRANCH ref in a required workflow — left `test_ci_gate_topology.py` at
      **15 passed**. An absence reads exactly like compliance, which is why the
      matcher lives here now instead of in two guards.

    Whole-line `#` comments are skipped and a trailing comment stripped, so a ref
    quoted in prose is not mistaken for an executed step. Returns the ref
    verbatim; callers decide what is pinnable (`./`, `docker://`)."""
    out = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith("#"):
            continue
        m = _USES_LINE_RE.match(strip_inline_comment(raw))
        if m:
            out.append((lineno, m.group("ref")))
    return out


# The comment starts at the FIRST whitespace-preceded `#` (the strip_inline_comment
# boundary); everything after it is the comment BODY. Anchoring the version to the
# end of the line instead would read `# pinned, see #479` as the label "479" — the
# trailing issue reference is the last `#` on the line. Caught by this module's own
# self-test, which is the reason a primitive gets one.
_COMMENT_BODY_RE = re.compile(r"\s+#(?P<body>.*)$")

# The label is the version at the HEAD of the comment body, and trailing context
# after it is allowed. Requiring the body to be a version and NOTHING else
# (`fullmatch`) was wrong in a way that disarms the consistency check rather
# than tripping it: this repo already ships
# `dependency-review-action@a1d282b3…  # v5.0.0 (node24)`, which read as
# UNLABELLED, so the site left the comparison silently. Adopt that existing
# style across an action's sites and the "one sha, one label" invariant has
# nothing left to compare — found by the false-negative review of #557, with a
# PoC that relabels one of seven `setup-python` sites a MAJOR out and stays
# green. Renovate's own `# tag=v1.2.3` spelling is accepted for the same reason.
#
# A version must start with `v` or contain a dot, so `# see #479` does not
# donate "479" as a label. The terminator set keeps `v7.0.0-rc1` whole while
# ending the token at a space, comma, semicolon or parenthesis.
# SEARCH the comment body for version tokens; do not anchor to its head and do
# not enumerate terminators. Both earlier rules failed in the SILENT direction —
# a form they could not read became "unlabelled", which drops the site from the
# comparison instead of flagging it:
#
#   fullmatch      `# v5.0.0 (node24)`            (the style this repo ships)
#   head+terminator `# v7.0.0: node24 runtime`, `(v7.0.0)`, `V7.0.0`, `pin to
#                   v7.0.0`, `ref=v7.0.0`, `~v7.0.0`, `v7.0.0/v7`, ... 18 of 20
#                   real-author forms measured by the review of #557
#
# Third attempt at this rule, so it stops enumerating shapes (ADR-001 §5) and
# asks the only question that matters: which version tokens does the body name?
# `v`-or-a-dot still required, so `# see #479` donates nothing and a bare `# 8`
# is not a version. Case-insensitive because `V7.0.0` is the same claim.
#
# DO NOT read that as "prose cannot donate a label" — a bare DOTTED number still
# can. `# 3.11` beside a `setup-python` pin (a maintainer noting the Python
# version) yields the label `3.11`, as do `# 1.2` and `# 2026.09.17`. Nothing
# distinguishes a version from any dotted number without knowing the action, and
# the direction is over-report, so it is documented rather than guessed at. Left
# open deliberately by the review of #557; stated here because the next audit
# would otherwise re-derive it from the sentence above.
#
# TWO OR MORE distinct tokens is AMBIGUOUS and is NOT guessed at. `# v7.0.0 ->
# v8.0.0` names two versions and picking either is a coin flip that would then
# be asserted as fact. The primitive returns None, and the guard reports the
# line — see `ambiguous_label_lines`. Silence would be the bypass; a report is
# a false alarm at worst.
_VERSION_TOKEN_RE = re.compile(
    r"(?<![\w.])(?:v\d[\w.+-]*|\d+\.[\w.+-]+)", re.IGNORECASE
)


# A LAYERING declaration, consumed by the meta-guard in
# `test_ci_guard_assertion_scoping.py`: `{low-level primitive: the decision
# function that wraps it}`. A guard module must call the VALUE, never the KEY.
#
# The shape this exists for, measured: `label_candidates` was written so nobody
# has to decide what `version_tokens` output MEANS, and the second caller
# (`ambiguous_label_lines`) reached past it and re-decided differently — so one
# comment shape was labelled correctly by one path and reported ambiguous by the
# other, with a failure message asserting something false. The divergence was
# only observable on a comment nobody had written yet; this fails the moment the
# second caller is typed.
#
# NOT every shared helper belongs here. `strip_inline_comment` and
# `strip_inline_comment_sh` have 16 and 14 callers and are PEERS chosen by
# language, not layers — a naive "one caller per primitive" rule would wrongly
# flag them. The entry is warranted only when calling the key requires making a
# decision the value already made.
WRAPPED_PRIMITIVES = {"version_tokens": "label_candidates"}

_BRACKETED_RE = re.compile(r"\([^)]*\)|\[[^\]]*\]")


def label_candidates(comment_body: str) -> list:
    """Version tokens a comment OFFERS as the label, bracketed context removed.

    The discriminator for "ambiguous" is BRACKETING, not count. `# v7.0.0 ->
    v8.0.0` names two alternatives at the same level and must not be guessed at;
    `# v4.38.0 (CodeQL bundle 2.19.0)` names one version plus context, and this
    repo pins four actions — codeql-action, both zaproxy actions,
    lighthouse-ci-action — whose most useful annotation is exactly the bundled
    scanner's version. Counting tokens flat reported all four as ambiguous, and
    the remedy it offered was to delete the informative half of the comment,
    which trains people toward barer pins: against this guard's own purpose.

    The house style `# v5.0.0 (node24)` survived only because `node24` has no
    dot — `# v5.0.0 (node 24.1)` did not. A cliff edge, not a margin.

    Falls back to the whole body when nothing is left outside the brackets, so
    `# (v7.0.0)` and `# latest (v7.0.0)` still resolve."""
    outside = version_tokens(_BRACKETED_RE.sub(" ", comment_body))
    return outside or version_tokens(comment_body)


def version_tokens(comment_body: str) -> list:
    """Distinct version-like tokens named in a comment body, order preserved."""
    seen, out = set(), []
    for raw in _VERSION_TOKEN_RE.findall(comment_body):
        # Case-FOLDED, not just matched case-insensitively: `# V7.0.0` and
        # `# v7.0.0` are the same claim, so returning them verbatim would make
        # the consistency check report a conflict between two spellings of one
        # version — a false alarm, and the direction that gets a guard disabled.
        tok = raw.rstrip(".-+").lower()
        if tok and tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def uses_refs_labeled(text: str) -> list:
    """`(lineno, ref, label)` for every `uses:` value, where `label` is the
    trailing version comment (`# v7.0.0` -> `"v7.0.0"`) or `None`.

    Exists because `uses_refs` STRIPS that comment — correct for every caller
    that asks "is this ref pinned", and useless for the one that asks "does the
    label agree with the pin". Built on the same `_USES_LINE_RE` and the same
    `strip_inline_comment` boundary rather than a second matcher, because the
    ref regex has been fixed in three directions (quoted key, space before the
    colon, quoted value) and a copy would inherit none of them.

    The label is read from the RAW line, taken from the HEAD of the comment body
    with trailing context allowed (`# v5.0.0 (node24)` -> `"v5.0.0"`), so an
    explanatory comment (`# pinned, see #479`) reads as unlabelled rather than as
    a bogus version. Whitespace before the `#` is required, matching
    `strip_inline_comment`: a `#` inside the ref itself is part of the token, not
    a comment. See `_LABEL_RE` for why "version and nothing else" was the wrong
    rule — it silently DROPPED sites from the comparison instead of flagging
    them."""
    out = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith("#"):
            continue
        m = _USES_LINE_RE.match(strip_inline_comment(raw))
        if not m:
            continue
        cm = _COMMENT_BODY_RE.search(raw)
        label = None
        if cm:
            toks = label_candidates(cm.group("body"))
            if len(toks) == 1:
                label = toks[0]
        out.append((lineno, m.group("ref"), label))
    return out


# A `uses:` inside a YAML FLOW mapping (`- { uses: x@sha, with: {...} }`). Actions
# runs it — PyYAML resolves the step fully — but `_USES_LINE_RE` anchors the key to
# the start of the line, so the whole ref is invisible to every line-scanning guard
# in this repo. Rather than widen the shared matcher (which would change what the
# SHA-pin, gate-topology and template guards all see, in one PR, as a side effect
# of a blind-spot fix), this FAILS CLOSED on the form: ADR-001 §5's rule for a
# shape the scanner provably cannot read. Each of the three guards built on
# `uses_refs` asserts this over its OWN corpus — leaning on a sibling is the
# attribution trap, since that sibling's coverage can narrow for unrelated
# reasons and take the others quiet with it.
#
# The matcher captures the VALUE and the two consumers below filter it, rather
# than each baking its own value class in. They are PEERS chosen by ref kind, not
# layers, so this is deliberately not a `WRAPPED_PRIMITIVES` entry: an action-ref
# guard and a local-action guard want different subsets and neither decision
# subsumes the other.
#
# A flow map opened on the PRECEDING line (`- {` then `uses:` at column 0 of its
# own line) is not matched and needs no match — `uses_refs` sees it.
_FLOW_USES_RE = re.compile(
    r"""[{,]\s*['"]?uses['"]?\s*:\s*['"]?(?P<ref>[^\s,}'"#]+)""", re.IGNORECASE
)
# An `owner/repo[/path]@ref` action reference, and NOT a local `./…` one — the
# two filters below must not both fire, and `[\w.-]+` would otherwise accept the
# leading dot of a directory named e.g. `./x@v1` (legal on disk and legal to
# `uses:`), reporting it twice.
#
# `+` is in the rev class because it is a legal git refname character and semver
# build metadata uses it (`@v1.0.0+build.1`). The block-form SHA-pin loop flags
# such a ref — it is not 40 hex — so the flow-form backstop must see it too, or
# the two halves disagree. `~ ^ : ? * [ \` are NOT legal in a refname and stay
# out. Anchoring with `$` is what makes this a real value check rather than a
# prefix match, so the class has to be right instead of merely permissive.
_ACTION_REF_RE = re.compile(r"^(?!\./)[\w.-]+/[\w./-]+@[\w.+/-]+$")


def flow_uses_lines(text: str) -> list:
    """`(lineno, ref, line)` for every `uses:` written in a YAML FLOW mapping.

    Unfiltered on purpose — callers keep the ref kinds they enforce something
    about. Filtering is what stops this crying wolf: matching the KEY alone fired
    on five ordinary lines that are not steps (a step `- name:` containing the
    word `uses:`, an `if:` expression quoting it, and three `run:` bodies with
    `{uses: …}` in jq/JSON/python), measured by the false-positive review of
    #557. A check that fires on a step name is one someone deletes rather than
    obeys.
    """
    out = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith("#"):
            continue
        for m in _FLOW_USES_RE.finditer(raw):
            out.append((lineno, m.group("ref"), raw.strip()))
    return out


def unscannable_uses_lines(text: str) -> list:
    """`(lineno, line)` for every flow-style ACTION ref the line matcher misses.

    For the guards that enforce SHA-pinning and label agreement. `docker://…`
    and local `./…` refs are excluded because those hit the `continue` in
    test_ci_gate_topology's SHA-pin loop in block form too — flow style opens no
    hole there that the block form does not already have. A local ref DOES
    matter elsewhere; that is `unscannable_local_uses_lines`, not this.
    """
    return [
        (lineno, line)
        for lineno, ref, line in flow_uses_lines(text)
        if _ACTION_REF_RE.match(ref)
    ]


def unscannable_local_uses_lines(text: str) -> list:
    """`(lineno, line)` for every flow-style LOCAL (`./…`) ref the matcher misses.

    For the adopter-prereqs guard, whose invariant is about local action paths
    resolving in someone else's repo — the one ref kind `unscannable_uses_lines`
    deliberately drops.
    """
    return [
        (lineno, line)
        for lineno, ref, line in flow_uses_lines(text)
        if ref.startswith("./")
    ]


def non_comment_lines(text: str) -> list:
    """The lines of `text` with whole-line `#` comments dropped."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def strip_comment_lines(text: str) -> str:
    """`text` with whole-line `#` comments removed, so a token living only in a
    comment cannot satisfy a presence check."""
    return "\n".join(non_comment_lines(text))


def strip_inline_comment(line: str) -> str:
    """A SINGLE line with a trailing inline `# ...` comment removed
    (e.g. `uses: foo@<sha>  # v1.2.3` -> `uses: foo@<sha>`). Requires whitespace
    before the `#` so a `#` inside a token (a URL fragment, a quoted value) is
    not stripped. Per-line and distinct from strip_comment_lines/non_comment_lines,
    which drop WHOLE comment lines from a multi-line text — several guards need
    the trailing-comment form when scanning one `run:`/`uses:` line at a time.

    Whitespace-only boundary: correct for YAML/Dockerfile lines (where `;#` is
    literal scalar content, NOT a comment). For SHELL lines use
    `strip_inline_comment_sh`, because bash starts a comment after a command
    separator with no intervening space (`echo x;#exit 1`)."""
    return re.sub(r"\s+#.*$", "", line)


# Positions after which a `#` begins a bash comment when it starts a new word,
# with NO intervening space: start-of-line, whitespace, the bash metacharacters
# (`;`, `&`, `|`, `(`, `)`, `<`, `>`), and the backtick (opening a command
# substitution starts a fresh command context, so `` `#cmd` `` is a comment too —
# verified by execution). A `#` preceded by a word char (`foo#bar`) or `$`/`{`
# (`${#var}`) is NOT a word start, so it is preserved.
_SH_COMMENT_BOUNDARY = " \t;&|()<>`"


def strip_inline_comment_sh(line: str) -> str:
    """A SINGLE shell line with its trailing bash comment removed, quote-aware.

    Unlike `strip_inline_comment` (whitespace-only), a `#` here begins a comment
    when it starts a bash word — after start-of-line, whitespace, a bash
    metacharacter (`;`, `&`, `|`, `(`, `)`, `<`, `>`), or a backtick — AND is not
    inside a single-/double-quoted string. Real bash treats `echo x;#exit 1`,
    `FILES=$(cmd)#…`, and `` echo x`#exit 1` `` as comments (the tail never runs)
    with no space before `#`; a whitespace-only stripper misses them, letting a
    token that survives only in such a comment satisfy a shell-scanning guard's
    presence check (ADR-001 §1; the class that hid a `;#exit 1` from the
    Security-Scan-Gate guard). A `#` inside quotes, or mid-word (`foo#bar`,
    `${#var}`), is preserved.

    ANSI-C `$'...'` quoting IS modeled: a `'` immediately preceded by an
    unescaped `$` opens an escape-aware string (bash reads `\\'` as a literal
    quote there), so `$'\\''` is one string and a trailing `#` is a real comment.
    Missing this was an UNDER-strip (false NEGATIVE) that hid a dead `exit 1` from
    the Security-Scan-Gate guard (ADR-001 §3 5th-pass finding), NOT the over-strip
    the earlier docstring claimed.

    KNOWN LIMITATIONS (all OVER-strip direction — they drop live text, causing a
    guard to see LESS, so a false ALARM, never a silent security bypass; none is
    triggered by the shell blocks the current guards scan, so they are documented
    rather than modeled): (1) per-line operation does not carry cross-line quote
    state, so a `#` on a continuation line of a multi-line double-quoted string is
    treated as a comment; (2) heredoc bodies are not recognized, so a literal `;#`
    inside a heredoc would be stripped; (3) a command substitution `$(...)` closing
    inside a word keeps the `#` literal (`x=$(cmd)#c` -> value `…#c`), but a single
    preceding-char model cannot tell that `)` from a subshell `)` (a real command
    boundary), so it over-strips. Revisit if a scanned guard block adopts one."""
    in_s = in_d = in_ansi = False
    prev = ""  # previous unescaped char; "" == start-of-line boundary
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if in_ansi:  # ANSI-C $'...': backslash escapes the next char (unlike '...')
            if c == "\\" and i + 1 < n:
                prev = "x"
                i += 2
                continue
            if c == "'":
                in_ansi = False
            prev = c
            i += 1
            continue
        if in_s:  # plain single quotes: no escaping in bash
            if c == "'":
                in_s = False
            prev = c
            i += 1
            continue
        if in_d:
            if c == "\\" and i + 1 < n:
                prev = "x"
                i += 2
                continue
            if c == '"':
                in_d = False
            prev = c
            i += 1
            continue
        if c == "\\" and i + 1 < n:  # unquoted escape
            prev = "x"
            i += 2
            continue
        if c == "'":
            # `$'` opens an ANSI-C (escape-aware) string; a plain `'` does not.
            if prev == "$":
                in_ansi = True
            else:
                in_s = True
            prev = c
            i += 1
            continue
        if c == '"':
            in_d = True
            prev = c
            i += 1
            continue
        if c == "#" and (prev == "" or prev in _SH_COMMENT_BOUNDARY):
            return line[:i].rstrip()
        prev = c
        i += 1
    return line


def strip_html_comments(text: str) -> str:
    """`text` with HTML/Markdown comments (`<!-- ... -->`, possibly multi-line)
    removed.

    Markdown has no `#` comment, so the `strip_comment_lines` family does not
    apply to the docs the catalog meta-guards scan. `<!-- -->` is the equivalent
    escape hatch: a catalog row parked inside one is invisible when rendered but
    still satisfies a raw substring presence check, so a guard could be dropped
    from the published inventory while `test_ci_catalog_completeness` stays
    green (the comment-evasion class of ADR-001 §1, in Markdown).

    An UNCLOSED `<!--` is left intact rather than eating the rest of the file:
    the pattern requires a closing `-->`, so a stray opener degrades to
    no-strip (under-strip, a false NEGATIVE for that one row) instead of
    blanking the document (which would make every consumer fail at once).

    A caller that PARSES, and so reads absence as deletion, needs the opposite
    answer — see `truncate_at_unclosed_html_comment`, which is a separate step on
    purpose because it must run AFTER fences are stripped.

    An opener inside an INLINE CODE SPAN does not count, for the same reason it
    does not in `truncate_at_unclosed_html_comment` — and this half was MISSING
    until an adversarial review measured it. Prose that spells the opener in
    backticks is ordinary documentation this repo writes about its own guards,
    and `docs/devsecops/ci-config-regression-guards.md:579` does exactly that.
    One `-->` added anywhere below it — which is what "add a note to the design
    notes" looks like — paired the span with that closer and deleted **52,504
    characters, 641 lines** of the published catalog:
    `test_ci_collector_table_completeness`'s enumeration went from 17 rows to 0.
    Both directions were live: a real ghost row hidden from
    `test_ci_catalog_no_ghost_rows`, and a spurious hard failure of the required
    `Lint` check on a legitimate docs edit.

    The span is masked length-preservingly, then the sub is computed over the
    masked copy and its surviving offsets are applied to the ORIGINAL, so a
    genuine comment is still removed with its real text and a backticked opener
    is left alone."""
    masked = _CODE_SPAN_RE.sub(lambda m: " " * len(m.group(0)), text)
    out = []
    last = 0
    for m in re.finditer(r"<!--.*?-->", masked, flags=re.DOTALL):
        out.append(text[last : m.start()])
        last = m.end()
    out.append(text[last:])
    return "".join(out)


def truncate_at_unclosed_html_comment(text: str) -> str:
    """`text` cut at the first `<!--` that has no `-->`, matching what CommonMark
    renders: an HTML block opened by `<!--` runs to the line containing `-->` or
    to the END OF DOCUMENT.

    The counterpart to `strip_html_comments`'s deliberate under-strip, for the
    callers that need the other direction. For a PRESENCE check an unterminated
    opener costs one false negative; for a PARSE it is a silent pass — a decision
    "retired" behind an unclosed opener stayed in
    `test_ci_adr_decision_numbering`'s list while vanishing from the rendered ADR
    along with everything below it.

    ORDER MATTERS, and getting it wrong was measured rather than reasoned about.
    Run this AFTER `strip_code_fences`, never before: a `<!--` shown as sample
    code inside a fence is not an HTML block to CommonMark, and truncating on it
    deleted decisions that render perfectly well (`markdown-it-py` 4.0.0
    `commonmark` mode: `<h3>` ids `[1, 2]` against the parse's `[]`). Running
    fences FIRST is not the fix either, taken alone — a fence marker living only
    inside a closed comment would then blank real content — so the sequence is:
    closed comments, then fences, then this.

    An opener inside an INLINE CODE SPAN does not count. `` see `<!--` in prose ``
    is ordinary documentation — this repo's own guard docstrings write it — and
    truncating on it makes a correct document fail, which is the direction that
    gets a guard weakened rather than repaired (#414). The span is masked
    length-preservingly so the offset of a real opener is unaffected.

    Assumes closed comments are already gone, which is what makes the search for
    a remaining `<!--` sound: after `strip_html_comments` any opener still
    present is unterminated by construction."""
    masked = _CODE_SPAN_RE.sub(lambda m: " " * len(m.group(0)), text)
    opener = masked.find("<!--")
    return text if opener == -1 else text[:opener]


def strip_html_blocks(text: str) -> str:
    """`text` with CommonMark HTML blocks (type 6) blanked, line count preserved.

    The third member of the family, after `strip_html_comments` and
    `strip_code_fences`, and it closes the same evasion from a third direction: a
    block opened by a known HTML tag runs to the NEXT BLANK LINE, so

        <div>
        ### §2 — Beta
        </div>

    renders the heading as raw HTML text a reader never sees as a heading, while
    a line-by-line scan reads it as a real one. Measured against `markdown-it-py`
    4.0.0: `<h3>` ids `[1]` from the renderer, `[1, 2]` from the parse — a silent
    pass, the same class as a decision retired into a comment or a fence.

    A BLANK LINE after the opening tag ends the block, so the ordinary
    `<div>\\n\\n### ...` spelling is untouched; only the no-blank-line form is a
    block. Run this AFTER `strip_code_fences`, so a `<div>` shown as sample code
    is not treated as markup."""
    out = []
    in_block = False
    for line in text.split("\n"):
        if in_block:
            if not line.strip():
                in_block = False
                out.append(line)
            else:
                out.append("")
            continue
        if _HTML_BLOCK_RE.match(line):
            in_block = True
            out.append("")
            continue
        out.append(line)
    return "\n".join(out)


_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")

# CommonMark HTML block type 6: the spec's own tag list. An ENUMERATION, and the
# right kind — it transcribes a published grammar rather than guessing at the
# forms of an evasion (ADR-001 §5 is about the latter). Matching any `<word>`
# instead would treat an autolink like `<https://example.com>` at line start as
# an HTML block and blank the paragraph after it.
_HTML_BLOCK_TAGS = (
    "address|article|aside|base|basefont|blockquote|body|caption|center|col|"
    "colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|"
    "form|frame|frameset|h1|h2|h3|h4|h5|h6|head|header|hr|html|iframe|legend|li|"
    "link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|"
    "section|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul"
)
_HTML_BLOCK_RE = re.compile(
    rf"^ {{0,3}}</?(?:{_HTML_BLOCK_TAGS})(?:[ \t/>]|$)", re.IGNORECASE
)

# An inline code span: a run of N backticks closed by another run of exactly N.
_CODE_SPAN_RE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.DOTALL)


def strip_code_fences(text: str) -> str:
    """`text` with the CONTENT of Markdown fenced code blocks blanked out.

    The Markdown sibling of `strip_html_comments`, and the other half of the same
    evasion class: a heading or list item inside a fence renders as sample code,
    not as document structure, but a line-by-line scan reads it as the real
    thing. `test_ci_adr_decision_numbering` measured both directions of that —
    a decision "retired" by wrapping it in a fence, or in an HTML comment, stayed
    in the parsed list, so the deletion its own docstring promises to catch went
    through green.

    Line COUNT is preserved (each stripped line becomes empty) so a caller that
    reports `file:line` keeps reporting the right line — the reason this blanks
    rather than deletes.

    Fence grammar per CommonMark, to the extent that matters here: three or more
    backticks or tildes, indented at most three spaces, closed by a run of the
    SAME character at least as long. An info string is allowed on the opener and
    not on the closer.

    An UNCLOSED fence blanks to end of file, which is the opposite of
    `strip_html_comments`'s choice and deliberate: an unterminated fence really
    does swallow the rest of a rendered document, so treating it as open is what
    a reader sees. Over-strip here is a false POSITIVE for a presence check and a
    LOUD failure for a parse — never a silent pass."""
    out = []
    fence = None
    for line in text.split("\n"):
        m = _FENCE_RE.match(line)
        if fence is None:
            # A BACKTICK fence's info string may not contain a backtick — the
            # spec forbids it so that ``` `code` ``` in a paragraph is not read as
            # a fence. Accepting it made ```` ```a`b ```` open a block here while
            # CommonMark treated it as a paragraph and let the NEXT ``` open an
            # unclosed fence that swallowed the rest of the document: a decision
            # invisible to a reader and still parsed. Tilde fences have no such
            # restriction.
            if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                fence = m.group(1)
                out.append("")
                continue
            out.append(line)
        else:
            # A closer is the same character, at least as long, and carries no
            # info string; anything else is content.
            if (
                m
                and m.group(1)[0] == fence[0]
                and len(m.group(1)) >= len(fence)
                and not m.group(2).strip()
            ):
                fence = None
            out.append("")
    return "\n".join(out)


def rendered_markdown(text: str) -> str:
    """`text` reduced by FOUR ENUMERATED Markdown evasions: closed comments,
    fenced code, HTML blocks, and everything after an unterminated `<!--`.

    SCOPE, stated first because an earlier draft of this docstring overclaimed
    and a second review rejected it for that. This does NOT compute "what a
    CommonMark reader sees". It removes four named constructs with regex and
    line-state primitives, and a stdlib regex cannot model CommonMark: code
    spans are inline constructs confined to one block, and `_CODE_SPAN_RE` is a
    lazy DOTALL pattern that crosses blank lines, headings and HTML blocks.
    MEASURED residual, by differential fuzz against `markdown-it-py` 4.0.0 over
    16,831 random 3-7 line documents: **14 shapes** where this keeps a row that a
    browser does not show. Down from 45 before the order fix below. Both numbers
    are REPRODUCIBLE from a committed test —
    `test_ci_markdown_scan_evasion.TestTheResidualIsBounded` runs that fuzz and
    pins 14 as a ceiling — so they are evidence rather than anecdote. The
    residual is real, it is not zero, and the number belongs here rather than in
    a commit message so the next reader does not trust this further than it
    earns.

    Two other figures were cited in review discussion and are NOT reproducible
    from this repo: that a single-pass block-state reducer scored 42, and that
    reordering to `C,F,T,B,T` / `T,C,F,T,B,T` gives 12 / 7 with over-strip
    rising from 8224 to 8407. Those came from throwaway prototypes that were
    never committed. They are recorded here as one-off measurements, not as
    citable evidence — if the single-pass approach is ever revisited, re-measure
    rather than trusting them.

    Closing the class properly means deriving the reduction from the renderer's
    token stream. That is deliberately NOT done here: `_ci_guard_util` is
    imported by every `test_ci_*.py`, and the `ci-guards` job runs them under
    `unittest` in an environment with **zero packages installed** on purpose
    (`lint.yml`: "so the job needs nothing installed at all"). A new dependency
    here breaks that job's whole reason to exist. The renderer stays where it
    belongs — in the cross-check, not in the primitive.

    ORDER: closed comments, fences, the unclosed opener, HTML blocks. Not a
    style choice, and re-deriving it by reasoning has now produced THREE wrong
    answers. Truncating before fences deletes decisions that render fine.
    Stripping fences before closed comments lets a fence marker inside a comment
    blank real content. And the version shipped one commit ago ran HTML blocks
    BEFORE the truncation, so `strip_html_blocks` blanked a `<!--` opener sitting
    inside an HTML block and left the truncation nothing to find — a two-line
    silent pass, no backticks needed, that defeated all five converted guards on
    the real 236 KB catalog while `markdownlint` exited 0. Found by differential
    fuzz, not by argument; it would not have been reachable by reading.

    Exists because that sequence was INLINE in one guard while five others
    scanned Markdown with less, or none. Five copies of a four-call chain is the
    shape that lets a fix land in one of them and read as done — the failure
    measured in the OCSF-loader series, where the first patch fixed one of two
    independent readers and the guard imported only the fixed one.

    Use for any guard whose subject is a published Markdown document — a
    catalog row, a table row, a heading. The direction of the resulting error
    differs by caller and both directions are wanted: for a PRESENCE check
    (`X must be listed`) a hidden row now reads as absent, which is the silent
    pass this closes; for a CITATION check (`X is listed but does not exist`) a
    hidden row stops being reported, which removes a false alarm about a row no
    reader can see."""
    return strip_html_blocks(
        truncate_at_unclosed_html_comment(
            strip_code_fences(strip_html_comments(text))
        )
    )


_JOB_KEY_RE = re.compile(r"""^  (?:"([A-Za-z0-9_-]+)"|'([A-Za-z0-9_-]+)'|([A-Za-z0-9_-]+)):\s*$""")


def top_level_jobs(text: str) -> list:
    """The job keys under a workflow's top-level `jobs:` map (2-space-indented
    `name:` lines), in document order. Stops at the dedent to the next top-level
    key, and strips trailing inline comments so `build:  # x` still matches.
    Returns a list; callers wrap in `set()` where set semantics are needed.

    The job key is read bare OR quoted (`"rogue":`). A quoted key used to be
    invisible here, which mattered because the consumer
    (`test_ci_gate_topology.test_every_job_is_gated_or_allowlisted`) asserts every
    job is in `lint-gate.needs` — so a quoted job was hidden from BOTH branch
    protection and the guard meant to notice that. Verified: the guard read green
    with an ungated `"rogue":` job present.

    Also reads the `jobs:` header bare or quoted, since a quoted `"jobs":` would
    otherwise skip the whole scan and return [] — an empty job list satisfies an
    "every job is gated" check vacuously."""
    jobs, in_jobs = [], False
    for raw in text.splitlines():
        if re.match(rf"^{yaml_key_pattern('jobs')}:\s*$", raw):
            in_jobs = True
            continue
        if in_jobs:
            if re.match(r"^\S", raw):  # dedent back to a top-level key
                break
            m = _JOB_KEY_RE.match(strip_inline_comment(raw))
            if m:
                jobs.append(m.group(1) or m.group(2) or m.group(3))
    return jobs


def top_level_blocks(text: str, key: str) -> list:
    """Every column-0 `key:` mapping BODY in `text`, comment-stripped.

    Exists because a whole-file scan for `issues: write` cannot tell a
    *permission* from an environment variable: the line is byte-identical under
    `permissions:` and under a step's `env:`, and only one of them grants
    anything. That is not hypothetical — it is the third recurrence of the same
    bypass in this repo (`test_ci_npm_publish` with `packages: write`;
    `test_ci_lychee_redirect_sweep` with `issues: write`/`contents: read`, proven
    green-while-defeated with the whole block deleted; and a fourth found by
    review before it shipped). Two of the three hand-rolled their own extractor,
    which is the failure `yaml_key_pattern`/`explicit_key_lines` exist to end.

    Returns a LIST, never the first match, so the caller can REFUSE a duplicate
    rather than guess: YAML keeps the last `permissions:` and a reviewer reads
    the first, so a second block is a divergence between what runs and what is
    reviewed — the direction that must fail loudly.

    Comment-stripping is done here (not left to the caller) because the key is
    matched as a BLOCK BOUNDARY: a `#` line at column 0 would otherwise end the
    body early, the truncation class `block_ends_at` documents."""
    pat = re.compile(rf"^{yaml_key_pattern(key)}\s*:\s*$")
    blocks, body, capturing = [], [], False
    for line in strip_comment_lines(text).splitlines():
        if capturing:
            if line.strip() and not line.startswith((" ", "\t")):
                blocks.append("\n".join(body))
                body, capturing = [], False
            else:
                body.append(line)
                continue
        if pat.match(strip_inline_comment(line)):
            capturing = True
    if capturing:
        blocks.append("\n".join(body))
    return blocks


_MAPPING_ENTRY_RE = re.compile(r"^(\s+)([A-Za-z][A-Za-z0-9_.-]*)\s*:\s*(\S.*?)\s*$")


def top_level_mapping(text: str, key: str) -> dict:
    """DIRECT scalar children of the first column-0 `key:` mapping.

    Only entries at the block's own minimum indent are returned, so a nested
    mapping one level deeper cannot be mistaken for a child of `key` — the same
    reason `key_column` exists rather than a hardcoded `^ {2}`. Values are
    unquoted (`"1"` -> `1`) because YAML quoting is cosmetic here and a guard
    that distinguishes them just invites a cosmetic diff to break it.

    Returns `{}` when the key is absent, which callers must treat as a FINDING
    (an absent block means the token falls back to a repo/org default this guard
    cannot see), not as "nothing to check"."""
    blocks = top_level_blocks(text, key)
    if not blocks:
        return {}
    lines = [line for line in blocks[0].splitlines() if line.strip()]
    if not lines:
        return {}
    col = min(len(line) - len(line.lstrip()) for line in lines)
    out = {}
    for line in lines:
        m = _MAPPING_ENTRY_RE.match(line)
        if m and len(m.group(1)) == col:
            out[m.group(2)] = m.group(3).strip("\"'")
    return out


def join_continuations(text: str) -> str:
    """Join backslash-newline line continuations onto one line, so a shell/Docker
    instruction that wraps an argument onto the next line is seen as one command
    (e.g. `RUN pip install \\` + `prowler`)."""
    return text.replace("\\\n", " ")


def on_key_inline(line: str):
    """If `line` is a top-level GitHub Actions `on:` mapping key — bare or quoted
    (`on:` / `'on':` / `"on":`) — return the text after the colon (possibly empty,
    or flow-style content like `[push, pull_request]`). Otherwise return None.

    Only un-indented lines qualify: a nested `on:` under another key is not the
    workflow trigger."""
    s = line.rstrip()
    if s != s.lstrip():  # indented → not a top-level key
        return None
    for key in ("on:", "'on':", '"on":'):
        if s == key:
            return ""
        if s.startswith(key):
            return s[len(key):]
    return None


def extract_on_block(text: str) -> str:
    """Return a workflow's top-level `on:` trigger content: the inline remainder
    of the `on:` line (flow style) PLUS the indented child lines under it, up to
    the next top-level key. Whole-line comments are dropped AND trailing inline
    `#` comments are stripped per retained line (F-7), so neither a prose line nor
    a trailing comment mentioning a trigger can satisfy a consumer's presence
    check; bare/quoted `on:` keys are both handled."""
    body = []
    in_on = False
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if not in_on:
            inline = on_key_inline(line)
            if inline is not None:
                in_on = True
                inline = strip_inline_comment(inline)
                if inline.strip():
                    body.append(inline)  # flow-style content on the `on:` line
            continue
        # A new top-level key (non-space first char, non-empty) ends the block.
        if line and not line[0].isspace():
            break
        body.append(strip_inline_comment(line))
    return "\n".join(body)


_TRIGGER_KEY_RE_CACHE = {}


def trigger_block(on_block: str, trigger: str) -> str:
    """The content nested under ONE trigger key inside an `on:` block.

    `on_block` is the output of `extract_on_block`, so whole-line comments and
    trailing inline comments are already gone and a prose line naming a trigger
    cannot open a block here.

    Membership is decided by INDENTATION relative to the trigger key, and the
    block ends at the first non-blank line indented at or above it — a sibling
    trigger (`push:`, `schedule:`, ...) ends it. A flow-style value on the key
    line itself (`push: {branches: [main]}`) is captured too, so that form
    cannot slip past a block-only scan.

    The key is matched bare OR quoted via `yaml_key_pattern`, and the `:` is
    required immediately after the name, so `pull_request_target:` is never
    attributed to `pull_request:`.

    Returns "" when the trigger is absent — callers MUST assert the trigger
    exists separately, or every check against the empty block passes vacuously.

    Shared because a whole-`on:`-block scan proves a token EXISTS, never that it
    belongs to the trigger that fires: moving `branches: - main` from `push:` to
    `pull_request:` killed npm-publish.yml's version-bump auto-release with all
    1181 CI guards green (measured 2026-09-01). Scope to the block, then count.
    """
    key_re = _TRIGGER_KEY_RE_CACHE.get(trigger)
    if key_re is None:
        key_re = re.compile(rf"^(\s*){yaml_key_pattern(trigger)}:\s*(.*)$")
        _TRIGGER_KEY_RE_CACHE[trigger] = key_re
    body, indent = [], None
    for line in on_block.splitlines():
        if indent is None:
            m = key_re.match(line)
            if m:
                indent = len(m.group(1))
                if m.group(2).strip():
                    body.append(m.group(2))  # flow-style value on the key line
            continue
        if not line.strip():
            continue
        if len(line) - len(line.lstrip()) <= indent:
            break  # dedent to a sibling trigger
        body.append(line)
    return "\n".join(body)


# A mapping key at the start of a line, bare or quoted, capturing the key NAME.
#
# Deliberately generic rather than composed from `yaml_key_pattern`: that
# fragment takes one KNOWN key and matches its three spellings, whereas this
# reads whichever key is there and unquotes it, so comparison happens once on the
# parsed name and no call site can forget a spelling. That is the blindness that
# hit eight guards in #391/#393/#394.
_KEY_LINE_RE = re.compile(
    r"""^\s*(?:"(?P<dq>[^"]+)"|'(?P<sq>[^']+)'|(?P<bare>[^\s:#]+))\s*:(?:\s|$)"""
)


# The same generic reader as `_KEY_LINE_RE`, plus an optional sequence dash and a
# captured remainder. Kept separate because `keys_at_column` only needs the NAME
# and compares an externally supplied column, whereas a line-at-a-time scanner
# needs the key's OWN column and its value.
_ANY_KEY_LINE_RE = re.compile(
    r"""^(?P<prefix>\s*(?:-\s+)?)"""
    r"""(?:"(?P<dq>[^"]+)"|'(?P<sq>[^']+)'|(?P<bare>[^\s:#]+))"""
    r"""\s*:(?P<rest>\s.*|$)"""
)


def key_line(line: str):
    """`(col, name, rest)` if `line` DECLARES a YAML mapping key, else None.

    `col` is the key's own column (the sequence dash, when present, is part of the
    prefix — a `- run:` item's key sits one level in from its dash, and deriving
    that rather than assuming two characters is the `keys_at_column` lesson).
    `name` is unquoted, so `"run":` and `'run':` read the same as `run:`
    (#391/#393's quoted-key class). `rest` is the raw text after the colon.

    Whitespace or end-of-line is REQUIRED after the colon, because YAML only opens
    a mapping there: `a:b` and `a:|` are the plain scalars `"a:b"` / `"a:|"`
    (verified with PyYAML), not keys, and treating them as keys would invent
    structure a runner never sees.

    Exists so a scanner that must react to ANY key — for example to consume a
    block scalar belonging to some OTHER key before it can be mistaken for the one
    under inspection — does not hand-roll a key matcher and reinherit the quoted-key
    blindness this module was created to end."""
    m = _ANY_KEY_LINE_RE.match(line)
    if not m:
        return None
    name = m.group("dq") or m.group("sq") or m.group("bare")
    return len(m.group("prefix")), name, m.group("rest")


def keys_at_column(block: str, col: int) -> list:
    """The mapping keys declared at EXACTLY `col` spaces of indent in `block`.

    Column equality, not `^\\s{N}` and not "anywhere in the block". A key nested
    one level deeper belongs to some other mapping (a step's `env:` may legally
    hold a variable named `if`), and a key higher up belongs to the parent. Both
    directions matter: the first is a false alarm, the second is the silent miss
    that lets a disable hide inside the block.

    Never hardcode the column — DERIVE it from the construct you are inspecting.
    Dedenting a whole `steps:` list by 2 is valid YAML (a block sequence may sit
    at its parent key's indent) and a cosmetic diff, and it walks every step key
    out from under a fixed `^\\s{8}` anchor with the suite green.

    Introduced for #404's `workflow_level_disables`; shared here so the
    required-graph guard does not re-derive it."""
    out = []
    for raw in block.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if (len(raw) - len(raw.lstrip())) != col:
            continue
        m = _KEY_LINE_RE.match(raw)
        if m:
            out.append(m.group("dq") or m.group("sq") or m.group("bare"))
    return out


def key_column(block: str):
    """The column of `block`'s own mapping keys, or None for an empty body.

    The minimum indent over the body, ignoring blank AND COMMENT lines. A comment
    is not a mapping key, and one indented shallower than the real keys drags this
    minimum to itself — re-pointing every column-anchored matcher at a level that
    does not exist. Measured on the real `security-scan.yml`: a three-space
    `# regrouped` inside the `scan` job makes `_steps_of` derive `job_col = 3`, so
    its `^ {3}steps:` matches nothing and it returns NO STEPS.

    Direction, stated precisely because the first draft of this docstring got it
    wrong: that is a FALSE ALARM, not a bypass. On `main` the same mutation
    produced `7 failed` — the guard's own mutation self-tests broke, because a
    detector that sees no steps cannot report the violation they plant. So this
    fixes a guard that an ordinary authoring style breaks (with a message about
    "not caught" rather than about indentation), which #414 established is worth
    fixing on its own: a guard people have to fight gets weakened, not repaired.

    It is also load-bearing for `block_ends_at`. Once comments no longer end a
    block they are INSIDE it, so every `min(indent)` derivation would inherit the
    hazard at four call sites at once — which is why this is a shared primitive.

    Body only: the block's own header line is excluded, since it sits one level
    out by construction."""
    body = [
        ln for ln in block.splitlines()[1:]
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not body:
        return None
    return min(len(ln) - len(ln.lstrip()) for ln in body)


def block_ends_at(line: str, col: int) -> bool:
    """Whether `line` ENDS a mapping/sequence block whose body is indented past
    `col`.

    Blank lines and `#` COMMENT lines end nothing: YAML discards both before
    structure, so a mapping entry after them is still part of the same mapping.
    Every block collector in this repo guarded the blank case and NONE guarded the
    comment case, which was a live three-way bypass measured on 2026-08-11 — one
    comment line at the right column truncated the extracted block and every key
    after it became invisible:

        npm-publish.yml, a column-0 comment under `permissions:`
          PyYAML: {'contents': 'read', 'packages': 'write'}   <- write grant LIVE
          test_ci_npm_publish.py                              12 passed

        security-scan.yml, a comment at the gate STEP's dash column
          PyYAML: step keys ['continue-on-error', 'name', 'run']
          behaviour + required-graph                           61 passed

        security-scan.yml, a comment at the `scan` JOB's key column
          PyYAML: jobs.scan.continue-on-error = True
          behaviour + required-graph                           61 passed

    PLACEMENT DECIDES THE VERDICT, and getting it wrong invents a false negative:
    the same comment inserted at the START of the job truncates `steps:` away too,
    which trips unrelated assertions and looks "caught". Both bypasses above put
    the comment at the END of the block it terminates — the position an author
    regrouping keys would actually use. Attack the harness before believing it
    (the #411 lesson, re-earned here).

    The second and third defeat the guards written FOR that key (#404's
    `test_gate_step_does_not_swallow_its_exit_code` and #407's whole-graph rule),
    so the required `Security Scan Gate` stopped blocking a CRITICAL with the
    suite green. `packages: write` is the least-privilege regression
    `test_ci_npm_publish` exists to prevent, and its "structural catch-all"
    whole-block anchor passed because the TRUNCATED block really was exactly
    `contents: read`.

    DO NOT USE THIS FOR A BLOCK-SCALAR BODY (`run: |`, `args: >-`). Comments do
    not exist inside a scalar, and a less-indented `#` line does not keep one
    alive — measured, both spellings:

        a:\\n  run: |\\n    echo one\\n# c\\n    echo two\\n   -> ParserError
        a:\\n  x: 1\\n# c\\n  y: 2\\n                          -> {'a': {'x': 1, 'y': 2}}

    So `extract_run_block` must keep breaking on such a line: ignoring it would
    over-capture shell out of a workflow file, which is the execution-safety
    hazard that guard's docstring is mostly about. The two rules look
    inconsistent and are not — they follow the parser."""
    s = line.strip()
    if not s or s.startswith("#"):
        return False
    return (len(line) - len(line.lstrip())) <= col


_STEP_FIRST_KEYS = (
    "name", "uses", "id", "run", "if", "env", "shell", "with",
    "continue-on-error", "timeout-minutes", "working-directory",
)


def step_blocks(text: str) -> list:
    """The per-step blocks of every `steps:` sequence in `text`, comment-stripped.

    A step owns everything from its own `- <key>:` sequence item up to the next
    item at the SAME dash column, so an `if:` and the `run:` it gates are attributed
    to the same step — and a `gh issue create` sitting in a *different*,
    unconditional step is never credited to a conditional one. That attribution is
    the whole point: the two guards that use this (`test_ci_drift_watch_not_silent`,
    `test_ci_provenance_verify`) both assert "the step gated on X actually does
    something visible", which is meaningless without it.

    Two properties worth stating because they are what make the naive version wrong:

    - **Comment lines are stripped first** (`strip_comment_lines`), so a control
      parked behind a `#` cannot satisfy any presence check a caller runs over a
      block. The immunity lives HERE, not in each caller's `setUpClass` — that
      one-line, unasserted caller-side immunity is exactly what #420 could not
      account for.
    - **The dash column is DERIVED from the first item after `steps:`**, and only a
      dash at that column starts a new step. A `run: |` body is always indented
      deeper than its own step's dash, so YAML-shaped text inside a block scalar
      (`- name: x` in a documentation snippet, an issue-body heredoc) cannot split
      one step into two — an over-split would put the `if:` and its payload in
      different blocks and silently turn the caller's assertion into a false
      NEGATIVE. Step keys are read bare or quoted (`- "name":`) for the same
      reason (#391's quoted-key class).

    Returns a list of block strings in document order (empty list when there is no
    `steps:` key, so a caller asserting "some step does X" fails closed)."""
    step_key = "|".join(yaml_key_pattern(k) for k in _STEP_FIRST_KEYS)
    start_re = re.compile(rf"^(\s*)-\s+(?:{step_key})\s*:")
    steps_re = re.compile(rf"^(\s*){yaml_key_pattern('steps')}\s*:\s*$")

    blocks, cur = [], None
    steps_col = dash_col = None

    def flush():
        nonlocal cur
        if cur is not None:
            blocks.append("\n".join(cur))
            cur = None

    for line in strip_comment_lines(text).splitlines():
        if not line.strip():
            if cur is not None:
                cur.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        m_steps = steps_re.match(line)
        if m_steps:
            flush()
            steps_col, dash_col = len(m_steps.group(1)), None
            continue
        if steps_col is None:
            continue
        m_start = start_re.match(line)
        if m_start and (dash_col is None or indent == dash_col):
            flush()
            dash_col = indent
            cur = [line]
            continue
        if not line.lstrip().startswith("-") and indent <= steps_col:
            # Dedented back out of this job's `steps:` list.
            flush()
            steps_col = dash_col = None
            continue
        if cur is not None:
            cur.append(line)
    flush()
    return blocks


def job_block(text: str, job_key: str):
    """The block of the top-level job `job_key`, or None if not found uniquely.

    Bounded by INDENTATION (the first later line at 2 columns or less ends it),
    not by "the next `  <key>:`" — a bound that reads correct and breaks on the
    last job in a file. The header is matched bare or quoted, and comment lines
    cannot open a block, so a `#  scan:` decoy neither shadows the real job nor
    invents one.

    Returns None rather than guessing when the key appears zero or many times, so
    callers can fail CLOSED."""
    lines = text.splitlines()
    pat = re.compile(rf"^  {yaml_key_pattern(job_key)}\s*:\s*(?:#.*)?$")
    starts = [i for i, ln in enumerate(lines) if pat.match(strip_inline_comment(ln))]
    if len(starts) != 1:
        return None
    start = starts[0]
    out = [lines[start]]
    for line in lines[start + 1:]:
        if block_ends_at(line, 2):
            break
        out.append(line)
    return "\n".join(out)


def desired_contexts(script_text: str = None):
    """The required status-check names codified in `sync-repo-protection.sh`.

    That script is the repo's source of truth for branch protection and is itself
    pinned against live drift by `test_ci_branch_protection_codified.py`, so
    reading it keeps ONE source rather than a second hand-maintained list that
    could disagree with the real gate. Returns None when it cannot be parsed, so
    callers fail closed instead of proceeding on an empty set.

    Lives here rather than in one guard because more than one guard needs to know
    what the required checks are, and the second copy is where they drift apart —
    the class this module exists to end (#391/#393/#394). Reads the real script
    by default; pass `script_text` to test against a mutated copy."""
    if script_text is None:
        if not PROTECTION_SCRIPT.is_file():
            return None
        script_text = PROTECTION_SCRIPT.read_text(encoding="utf-8")
    m = re.search(
        r"""^\s*DESIRED_CONTEXTS=(['"])(?P<json>\[.*?\])\1""", script_text, re.M
    )
    if not m:
        return None
    try:
        value = json.loads(m.group("json"))
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, list) else None


def job_display_name(block: str, job_key: str) -> str:
    """A job's rendered check name: its `name:` value, else the job key itself —
    which is what GitHub uses, and what branch protection matches on.

    The `name:` key is read at the job's own indent column so a step's `name:`
    (deeper) cannot be mistaken for the job's."""
    col = key_column(block)
    if col is None:
        return job_key
    pat = re.compile(rf"^ {{{col}}}{yaml_key_pattern('name')}\s*:\s*(.+?)\s*$")
    for raw in block.splitlines()[1:]:
        m = pat.match(strip_inline_comment(raw))
        if m:
            return m.group(1).strip("\"'")
    return job_key


def required_aggregators(texts: dict):
    """`{filename: job_key}` for every job whose DISPLAY NAME is a codified
    required status check, plus fail-closed problems.

    Returns `(mapping, problems)`. A required context that resolves to zero or
    many jobs is a problem, not a silent skip: a guard walking an empty set of
    aggregators passes vacuously, which is exactly how one goes quietly dead."""
    contexts = desired_contexts()
    if not contexts:
        return {}, ["could not parse DESIRED_CONTEXTS from the protection script"]
    index = {}
    problems = []
    for fname, text in sorted(texts.items()):
        for key in top_level_jobs(text):
            block = job_block(text, key)
            if block is None:
                continue
            index.setdefault(job_display_name(block, key), []).append((fname, key))
    out = {}
    for ctx in contexts:
        hits = index.get(ctx, [])
        if len(hits) != 1:
            problems.append(
                f"required check {ctx!r} resolves to {len(hits)} jobs {hits} — "
                "a guard scoped by this mapping would run on the wrong file or "
                "on nothing at all"
            )
            continue
        fname, key = hits[0]
        out[fname] = key
    return out, problems


def job_needs(block: str) -> list:
    """The jobs listed under a job block's own `needs:` key, block- or flow-style.

    Scoped to the `needs:` sub-block at the job's key column, so a `- name` list
    item elsewhere in the job (a matrix entry, a step input) cannot masquerade as
    a dependency — nor mask one that was dropped."""
    lines = block.splitlines()
    if len(lines) < 2:
        return []
    col = key_column(block)
    if col is None:
        return []
    needs, in_needs = [], False
    key_re = re.compile(rf"^ {{{col}}}{yaml_key_pattern('needs')}\s*:\s*(.*)$")
    for raw in lines[1:]:
        line = strip_inline_comment(raw)
        m = key_re.match(line)
        if m:
            rest = m.group(1).strip()
            if rest.startswith("["):
                needs += re.findall(r"[A-Za-z0-9_.-]+", rest)
                in_needs = False
            elif rest:
                needs.append(rest.strip("\"'"))
                in_needs = False
            else:
                in_needs = True
            continue
        if in_needs:
            item = re.match(r"^\s+-\s*(.+?)\s*$", line)
            if item:
                needs.append(item.group(1).strip("\"'"))
            elif line.strip():
                in_needs = False
    return needs


def apply_mutation(text: str, old: str, new: str, *, count: int = 1) -> str:
    """`text` with `old` replaced by `new`, REFUSING to return an unchanged copy.

    Every mutation self-test rests on a fixture that must genuinely disable the
    control, and a fixture that quietly fails to apply turns the test into a
    tautology: the guard passes, the author reads "not caught", and either a real
    gap is missed or a correct guard gets "fixed".

    That is not hypothetical. The 2026-08-10 audit produced FIVE wrong probes,
    all of this one shape:

    1. a bash `case` arm moved to just BEFORE the `*)` catch-all — still
       perfectly reachable, so the guard was right to stay green;
    2. a section HEADER edited instead of the entry beneath it;
    3. a `job_block` case written only for end-of-file, where the discriminating
       shape is a following TOP-LEVEL key;
    4. `if: always()` deleted from a gate whose explanatory COMMENTS quote it
       verbatim — the repo's own comment-evasion class, biting the fixture
       instead of the guard;
    5. text injected onto a TestCase class that `setUpClass` then overwrote from
       disk, so the assertion ran against the unmutated real file.

    This helper closes shapes 2 and 5 mechanically (the substring must be present
    and the result must differ). SHAPE 4 IS NOW CLOSABLE TOO, by
    `apply_live_mutation` below — it requires the match to survive
    comment-stripping, so a fixture that edits the control's own explanatory
    comment raises instead of silently proving nothing. Prefer it whenever the
    target text carries comments that quote what they explain, which in this
    repo is most of them. Shapes 1 and 3 remain semantic — whether the edit
    disables the CONTROL, not merely whether it landed on live code — and no
    helper can decide them; use `assert_disables` for those, and state in the
    test why the mutant is really broken.

    Raises AssertionError rather than returning, so a stale fixture fails at the
    point of the mistake instead of surfacing as a confusing downstream pass.

    For a fixture whose target is a REGION rather than a substring (a whole
    `if … fi` block, the inside of a quoted argument), use
    `apply_regex_mutation` — not bare `re.sub`, which no-ops on a miss exactly
    like `str.replace`."""
    if old not in text:
        raise AssertionError(
            f"mutation fixture is stale: {old!r} not found in the target text — "
            "the file changed under the test, so this case proves nothing"
        )
    out = text.replace(old, new, count)
    if out == text:
        raise AssertionError(f"mutation {old!r} -> {new!r} left the text unchanged")
    return out


# (stripper, line-comment opener) per source language, chosen TOGETHER on
# purpose — see the SYNTAX paragraph in `apply_live_mutation`. `None` as the
# opener means the language has no line comment at all, which is true of
# Markdown and true of nothing else here.
_LIVE_SYNTAX = {
    "yaml": (strip_inline_comment, "#"),
    "sh": (strip_inline_comment_sh, "#"),
    "markdown": (lambda line: line, None),
}


class LiveScan(NamedTuple):
    """Where a needle occurs, split by whether the occurrence is LIVE.

    `all` and `live` are byte offsets into the scanned text; `comment` is
    `all - live`, precomputed because deriving it is exactly what went wrong.
    """

    all: tuple
    live: tuple

    @property
    def comment(self) -> tuple:
        return tuple(o for o in self.all if o not in set(self.live))


def live_offsets(text: str, old: str, *, syntax: str = "yaml") -> LiveScan:
    """THE PREDICATE `apply_live_mutation` USES, EXPOSED SO PROBES STOP
    REIMPLEMENTING IT.

    Written because a sweep over all 164 `apply_mutation` calls in this suite
    produced ten findings and ALL TEN WERE FALSE — the sweep had reimplemented
    "is this occurrence a comment?" two different wrong ways:

      * `line.startswith("#")` on Markdown, where `#` opens a HEADING. It
        reported a fixture as editing a comment whose needle had exactly ONE
        occurrence, so there was no ambiguity to resolve at all.
      * `old.strip().splitlines()[0] in <any comment line>` — a SUBSTRING of
        the needle, not an occurrence of it. Prose mentioning `env:` flagged a
        fixture whose needle is `"        env:\n"`, text `str.find` can never
        select there. Four "fragile" sites, all clean when measured properly.

    Ten wrong findings cost a migration PR's worth of work and nearly cost four
    unnecessary fixture rewrites. `apply_live_mutation` CALLS this function, so
    a probe that calls it is asking the same question the helper answers — not
    a paraphrase that agrees until it doesn't.

    Raises on a needle that does not occur at all, for the same reason
    `apply_mutation` does: a probe that silently scans for absent text reports
    "no hazard" indistinguishably from "no occurrences".
    """
    try:
        strip, line_comment = _LIVE_SYNTAX[syntax]
    except KeyError:
        raise AssertionError(
            f"unknown syntax {syntax!r}; expected one of "
            f"{sorted(_LIVE_SYNTAX)}. Add a key with a fixture proving how "
            "that language opens a comment — do not pass a stripper here."
        ) from None

    # Located on the WHOLE TEXT, not per line: every caller in this suite uses a
    # multi-line needle (`"\n          /tmp/actionlint\n"`) to pin exactly which
    # line it means. Liveness is then decided by the line the match STARTS on,
    # after skipping any leading newlines the needle used as an anchor.
    offsets = []
    i = text.find(old)
    while i != -1:
        offsets.append(i)
        i = text.find(old, i + 1)
    if not offsets:
        raise AssertionError(
            f"mutation fixture is stale: {old!r} does not appear at all in the "
            "target text — the file changed under the test, so this case proves "
            "nothing"
        )

    lines = text.splitlines(keepends=True)
    line_start, pos = [], 0
    for line in lines:
        line_start.append(pos)
        pos += len(line)

    lead = len(old) - len(old.lstrip("\n"))
    live = []
    for off in offsets:
        probe = off + lead
        idx = bisect.bisect_right(line_start, probe) - 1
        line = lines[idx]
        if line_comment and line.lstrip().startswith(line_comment):
            continue
        # The needle must begin inside the part of the line that SURVIVES
        # comment-stripping; anything past that boundary is prose.
        if probe - line_start[idx] < len(strip(line)):
            live.append(off)

    return LiveScan(all=tuple(offsets), live=tuple(live))


def apply_live_mutation(
    text: str, old: str, new: str, *, syntax: str = "yaml", expect_live: int = 1
) -> str:
    """`apply_mutation`, but the occurrence replaced must be on a LIVE line.

    CLOSES SHAPE 4, which `apply_mutation` above documents as unclosable: a
    fixture that edits the control's own explanatory COMMENT instead of the
    control. `str.replace` takes the FIRST occurrence, and in this repo the
    comment usually comes first, because the comment quotes the command it
    explains.

    Measured, twice in one session, both silent:

      * re-breaking `prowler-python-watch.yml` to check a fix,
        `replace("|| result_code=$?", "|| true")` hit the copy inside the
        comment three lines above the live command. Every token check still
        passed, the tool correctly reported nothing, and the conclusion drawn
        was "the detector does not work".
      * mutating `protection-drift-watch.yml`, the target chosen was
        `token_present == 'true'` while the pin demands `== 'false'`. Same
        outcome: a clean pass read as a missing detection.

    `apply_mutation` cannot catch either — both genuinely change bytes, so its
    "did the text change" check is satisfied. This one requires the match to
    survive comment-stripping, so a comment-only hit raises instead.

    SYNTAX IS ONE PARAMETER, NOT TWO, BECAUSE TWO WERE SEPARATELY DISABLEABLE.
    This took a `strip=` callable and a `line_comment=` opener. Measured on the
    tenth adversarial pass: `line_comment=None` alone is caught, because dropping
    the comment filter INFLATES the live count and `expect_live` then raises —
    but that raise says "name the count you mean", and an author who follows it
    to `expect_live=2` lands the mutation back inside the comment with every
    check green. A two-step bypass whose second step is the error message's own
    advice is not a bypass anyone has to be adversarial to walk into.

    So the stripper and the opener are chosen together, by language, and
    "comments off" is not a value `syntax` can take: `yaml` (whitespace
    boundary — also right for Dockerfiles), `sh` (bash opens a comment straight
    after `;`/`&`/`|`/`)` with no space), `markdown` (no line comments exist; `#`
    opens a HEADING). Add a key with a fixture rather than reaching for a knob.

    LIVENESS IS JUDGED ON THE LINE THE MATCH STARTS ON. A multi-line needle
    whose TAIL falls in a comment is still accepted and still edited — measured,
    and left as is: the alternative is to reject needles that deliberately span
    a comment, and no caller here does that. Know it before writing one that
    does.

    THE COUNT PARAMETER IS DELIBERATELY NOT CALLED `count`. `apply_mutation`'s
    `count` is `str.replace`'s — HOW MANY occurrences to replace. This one is
    `expect_live`: how many live occurrences must EXIST, of which the first is
    replaced. A migration that mechanically carries `count=1` across would keep
    a passing call passing while changing what the number asserts, and the two
    only diverge once a second occurrence appears — i.e. later, silently, in
    someone else's change.

    MARKDOWN CALLERS MUST PASS `syntax="markdown"`. A line opening with `#` is
    a comment in YAML, shell and Python — and a HEADING in Markdown. Measured: a
    sweep of every `apply_mutation` call in this suite flagged the ADR
    citation-spelling fixture as editing a comment, and its target turned out to
    be `### 3.3 ... (ADR-001 §5)`, a heading holding the anchor's ONLY
    occurrence. The sweep was wrong, not the fixture — but a Markdown caller
    using the default here would be refused for the same reason.

    Still cannot decide SEMANTICS — whether the edit disables the control rather
    than merely landing on it. That remains `assert_disables`' job, and stating
    in the test why the mutant is really broken remains the author's.
    """
    scan = live_offsets(text, old, syntax=syntax)
    offsets, live = scan.all, scan.live

    if not live:
        raise AssertionError(
            f"mutation fixture is stale: {old!r} appears {len(offsets)}x but on "
            "no LIVE line — only inside comments. Editing a comment changes "
            "bytes without touching the control, which is how two probes in "
            "this suite reported a working detector as broken."
        )
    if len(live) != expect_live:
        at = [text.count("\n", 0, o) + 1 for o in live]
        raise AssertionError(
            f"{old!r} starts on {len(live)} live lines, expected {expect_live}: "
            f"lines {at}. Narrow the needle, or name the count you mean — "
            "replacing the first silently picks one for you."
        )

    off = live[0]
    out = text[:off] + new + text[off + len(old):]
    if out == text:
        raise AssertionError(f"mutation {old!r} -> {new!r} left the text unchanged")
    return out


def apply_regex_mutation(text: str, pattern: str, repl: str, *, count: int = 1, flags: int = 0) -> str:
    """`apply_mutation` for fixtures whose target is a REGION, not a substring.

    Some mutations cannot be expressed as a literal: deleting a whole `if … fi`
    block, or rewriting the contents of a quoted argument, needs a pattern. The
    fixtures that did so called `re.sub` directly and so opted out of every check
    `apply_mutation` exists to provide — and `re.sub` fails the same silent way
    `str.replace` does, returning the input unchanged when nothing matched.

    Same two mechanical checks (the pattern must match; the result must differ),
    plus one the literal API does not need:

    **The match must not be ambiguous.** With a substring you can eyeball where it
    occurs; with a pattern you cannot, and this repo has already executed a
    stranger's `run:` body because a greedy regex matched more than its author
    believed (`test_ci_security_gate_behaviour`'s prototype started
    `python3 -m http.server`). So more matches than `count` is an error rather
    than a silent first-wins: narrow the pattern, or raise `count` deliberately.
    `count=0` means "every match" (`re.sub`'s own convention) and skips that
    check.

    It cannot check that the pattern matched the region you MEANT — that is the
    same semantic limit `apply_mutation` documents. Read the mutant."""
    matches = list(re.finditer(pattern, text, flags))
    if not matches:
        raise AssertionError(
            f"mutation fixture is stale: pattern {pattern!r} matched nothing in the "
            "target text — the file changed under the test, so this case proves nothing"
        )
    if count > 0 and len(matches) > count:
        raise AssertionError(
            f"pattern {pattern!r} matched {len(matches)} times but count={count} — "
            "refusing to guess which occurrence the fixture meant. Narrow the "
            "pattern, or pass the count you intend (0 for all)."
        )
    out = re.sub(pattern, repl, text, count=count, flags=flags)
    if out == text:
        raise AssertionError(f"mutation {pattern!r} -> {repl!r} left the text unchanged")
    return out


def assert_disables(detector, clean_text: str, mutant_text: str, label: str = ""):
    """Assert `detector` is quiet on `clean_text` and fires on `mutant_text`.

    Pins BOTH directions in one place, because either alone is satisfiable by a
    broken detector: one that always fires passes the mutant half, and one that
    never fires passes the clean half. Returns the mutant findings so a caller
    can assert on their content."""
    where = f" [{label}]" if label else ""
    clean = detector(clean_text)
    if clean:
        raise AssertionError(f"detector fired on the CLEAN text{where}: {clean!r}")
    found = detector(mutant_text)
    if not found:
        raise AssertionError(
            f"detector did NOT fire on the mutant{where} — either the guard has a "
            "gap, or the mutation does not actually disable the control. Check the "
            "SECOND possibility first (see apply_mutation)."
        )
    return found
