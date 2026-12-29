#!/usr/bin/env python3
"""actions-guard — audit a GitHub Actions workflow before you trust it.

Workflows run with your repository token and your secrets. A workflow
copied from a blog can check out untrusted pull-request code under
``pull_request_target``, interpolate an issue title straight into a shell
command, echo a secret into the log, or pin a third-party action to a
moving branch that someone else can rewrite tomorrow. This tool reads
the YAML first and reports what it finds, with line numbers.

Zero dependencies (the scan is line-based, no YAML parser needed).
Usage:

    python actions_guard.py .github/workflows/ci.yml
    python actions_guard.py --json workflow.yml
    cat workflow.yml | python actions_guard.py -
    python actions_guard.py --fail-on warning workflow.yml

Exit code is 1 when a finding at or above --fail-on (default: error)
is present, 2 when the input cannot be read, else 0.
Secret values are never printed back.

Built by Taha Ahsan.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
SEVERITY_PENALTY = {"info": 3, "warning": 10, "error": 25}

USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MOVING_REFS = {"main", "master", "latest", "head", "develop", "trunk"}
RUN_RE = re.compile(r"^\s*-?\s*run:\s*(.*)$")
EXPR_RE = re.compile(r"\$\{\{\s*([^}]+)\}\}")
# Contexts an attacker can control the text of (titles, bodies, branch names).
UNTRUSTED_CONTEXTS = (
    "github.event.issue.title", "github.event.issue.body",
    "github.event.pull_request.title", "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.comment.body", "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title", "github.event.discussion.body",
    "github.event.pages", "github.head_ref",
    "github.event.commits", "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
)
PIPE_TO_SHELL_RE = re.compile(
    r"(curl|wget|irm|iwr)\b[^|]*\|\s*(sh|bash|zsh|powershell|pwsh|python3?|node)\b",
    re.IGNORECASE)
TOKEN_SHAPE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
SECRET_ECHO_RE = re.compile(
    r"\b(echo|printf|Write-Host|Write-Output|print)\b[^\n]*"
    r"(\$\{\{\s*secrets\.|\$[A-Z_]*SECRET|\$[A-Z_]*TOKEN)",
    re.IGNORECASE)
PR_HEAD_CHECKOUT_RE = re.compile(
    r"(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)")
WRITE_ALL_RE = re.compile(r"^\s*permissions:\s*write-all\s*$")
PERM_WRITE_RE = re.compile(r"^\s{2,}([a-z-]+):\s*write\s*$")
SELF_HOSTED_RE = re.compile(r"runs-on:.*self-hosted")
TIMEOUT_RE = re.compile(r"^\s*timeout-minutes:")
JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
DOCKER_USES_RE = re.compile(r"^docker://([^@\s]+)(?:@(\S+))?$")


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    advice: str


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit(text: str) -> dict:
    """Audit workflow YAML text; return score, grade and findings."""
    lines = text.splitlines()
    findings: list[Finding] = []

    def add(rule, severity, line, message, advice):
        findings.append(Finding(rule, severity, line, message, advice))

    has_pull_request_target = any(
        re.search(r"\bpull_request_target\b", ln) for ln in lines)
    has_permissions = any(
        re.match(r"^\s*permissions:", ln) for ln in lines)
    has_timeout = any(TIMEOUT_RE.match(ln) for ln in lines)
    in_run_block = False
    run_indent = 0
    current_job_line = 0
    jobs_seen = 0

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())

        job = JOB_RE.match(raw)
        if job and job.group(1) not in ("on", "env", "permissions",
                                        "concurrency", "defaults"):
            jobs_seen += 1
            current_job_line = idx

        # AG101 — pull_request_target runs with secrets + write token.
        if re.search(r"\bpull_request_target\b", raw):
            add("AG101", "warning", idx,
                "pull_request_target trigger: this workflow runs in the "
                "base repository context, with secrets and a write token, "
                "even for pull requests from forks.",
                "Prefer pull_request. If you must use pull_request_target, "
                "never check out or run code from the pull request head.")

        # AG102 / AG103 — action pinning.
        uses = USES_RE.match(raw)
        if uses:
            ref = uses.group(1)
            docker = DOCKER_USES_RE.match(ref)
            if docker:
                tag = docker.group(2) or ""
                if not tag or tag == "latest":
                    add("AG103", "warning", idx,
                        f"Docker action '{ref}' uses a moving or missing "
                        "image tag.",
                        "Pin the image by digest (image@sha256:...) so "
                        "the code cannot change under you.")
            elif ref.startswith("./") or ref.startswith("../"):
                pass  # local action in this repo: reviewed with the code
            elif "@" not in ref:
                add("AG102", "error", idx,
                    f"Action '{ref}' has no ref at all; GitHub will use "
                    "the repository's default branch.",
                    "Pin actions to a full commit SHA, e.g. "
                    "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683.")
            else:
                name, _, version = ref.rpartition("@")
                if version.lower() in MOVING_REFS:
                    add("AG102", "error", idx,
                        f"Action '{name}' is pinned to the moving branch "
                        f"'{version}'; whoever can push there controls "
                        "code that runs with your token.",
                        "Pin to a full 40-character commit SHA and update "
                        "it deliberately (Dependabot can propose bumps).")
                elif not SHA_RE.match(version):
                    add("AG102", "info", idx,
                        f"Action '{name}' is pinned to tag '{version}', "
                        "which its owner can move.",
                        "For supply-chain safety, pin to a full commit "
                        "SHA and keep the tag in a comment.")

        # AG104 — write-all permissions.
        if WRITE_ALL_RE.match(raw):
            add("AG104", "error", idx,
                "permissions: write-all grants the workflow token write "
                "access to everything, including contents and packages.",
                "List only the permissions each job needs, e.g. "
                "permissions: { contents: read }.")

        # AG105 — broad write permissions worth a second look.
        perm = PERM_WRITE_RE.match(raw)
        if perm and perm.group(1) in ("contents", "packages",
                                      "id-token", "actions"):
            add("AG105", "info", idx,
                f"Token permission '{perm.group(1)}: write' is granted; "
                "make sure this job really needs it.",
                "Drop write permissions the job does not use; split "
                "publishing into its own job if only one step needs it.")

        # AG106 — checking out the PR head under pull_request_target.
        if has_pull_request_target and PR_HEAD_CHECKOUT_RE.search(raw):
            add("AG106", "error", idx,
                "This workflow checks out the pull request head while "
                "running under pull_request_target: untrusted code runs "
                "with your secrets and write token (the classic "
                "'pwn request').",
                "Check out the base branch instead, or split the work: "
                "build untrusted code in a pull_request workflow with no "
                "secrets, then act on its artifacts in a separate "
                "workflow_run job.")

        # AG107 — self-hosted runner.
        if SELF_HOSTED_RE.search(raw):
            add("AG107", "warning", idx,
                "Self-hosted runner: workflow code runs on your own "
                "machine, and fork pull requests can reach it on public "
                "repositories.",
                "Use GitHub-hosted runners for public repos, or require "
                "approval for first-time contributors and use ephemeral "
                "runners.")

        # AG108 — hard-coded secret shapes (value never printed).
        if TOKEN_SHAPE_RE.search(raw):
            add("AG108", "error", idx,
                "A value shaped like a live API key or private key is "
                "hard-coded in the workflow (value hidden).",
                "Move it to repository secrets and rotate the exposed "
                "credential; it is in git history now.")

        # Run commands: inline `run: ...` and block scalars under run:.
        run = RUN_RE.match(raw)
        run_text = None
        if run:
            run_text = run.group(1)
            in_run_block = run_text.strip() in ("|", ">", "|-", ">-",
                                                "|+", ">+")
            run_indent = indent
            if in_run_block:
                run_text = None
        elif in_run_block:
            if indent > run_indent:
                run_text = stripped
            else:
                in_run_block = False

        if run_text:
            # AG109 — script injection via untrusted context in run:.
            for expr in EXPR_RE.findall(run_text):
                ctx = expr.strip()
                if any(ctx.startswith(u) for u in UNTRUSTED_CONTEXTS):
                    add("AG109", "error", idx,
                        f"Untrusted value '${{{{ {ctx} }}}}' is "
                        "interpolated directly into a shell command; an "
                        "attacker who controls that text can inject "
                        "commands.",
                        "Pass it through an env: variable and reference "
                        "the variable quoted, e.g. env: TITLE: "
                        "${{ github.event.issue.title }} then \"$TITLE\".")
                elif ctx.startswith("inputs.") or \
                        ctx.startswith("github.event.inputs."):
                    add("AG110", "warning", idx,
                        f"Workflow input '${{{{ {ctx} }}}}' is "
                        "interpolated into a shell command.",
                        "Pass inputs through env: variables and quote "
                        "them, so a crafted input cannot inject commands.")
            # AG111 — secret echoed to the log.
            if SECRET_ECHO_RE.search(run_text):
                add("AG111", "error", idx,
                    "A secret appears to be printed to the workflow log.",
                    "Never echo secrets; GitHub masks known values, but "
                    "transformed or split values leak. Pass secrets only "
                    "to the tool that needs them.")
            # AG112 — curl | bash.
            if PIPE_TO_SHELL_RE.search(run_text):
                add("AG112", "warning", idx,
                    "A downloaded script is piped straight into a shell; "
                    "you run whatever the server sends today.",
                    "Download, verify a checksum or signature, then run "
                    "the pinned file.")
            # AG113 — chmod 777 / sudo in run steps.
            if re.search(r"\bchmod\s+(-R\s+)?777\b", run_text):
                add("AG113", "warning", idx,
                    "chmod 777 makes files world-writable inside the job.",
                    "Grant the narrowest mode that works, e.g. 755 for "
                    "scripts or 644 for data.")

    # AG114 — no permissions block anywhere: default token scope applies.
    if not has_permissions:
        add("AG114", "warning", 1,
            "No permissions: block anywhere, so the workflow token gets "
            "the repository's default (often permissive) scope.",
            "Add a top-level permissions: { contents: read } and widen "
            "only the jobs that need more.")

    # AG115 — no timeout: a hung job can burn the full 6-hour limit.
    if jobs_seen and not has_timeout:
        add("AG115", "info", current_job_line or 1,
            "No timeout-minutes anywhere; a hung job runs until the "
            "6-hour platform limit.",
            "Set timeout-minutes on each job (for example 15) so stuck "
            "jobs fail fast and cheap.")

    findings.sort(key=lambda f: (f.line, f.rule))
    score = max(0, 100 - sum(SEVERITY_PENALTY[f.severity]
                             for f in findings))
    return {
        "score": score,
        "grade": _grade(score),
        "findings": [asdict(f) for f in findings],
    }


def render_text(result: dict, source: str) -> str:
    lines = [f"actions-guard: {source}",
             f"Score: {result['score']}/100  Grade: {result['grade']}"]
    if not result["findings"]:
        lines.append("No findings. This workflow looks clean.")
    for f in result["findings"]:
        lines.append(f"  [{f['severity'].upper()}] {f['rule']} "
                     f"line {f['line']}: {f['message']}")
        lines.append(f"      fix: {f['advice']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit a GitHub Actions workflow before you trust it.")
    parser.add_argument("path", help="workflow YAML file, or - for stdin")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                        default="error",
                        help="lowest severity that fails (default: error)")
    args = parser.parse_args(argv)

    try:
        if args.path == "-":
            text = sys.stdin.read()
            source = "<stdin>"
        else:
            text = Path(args.path).read_text(encoding="utf-8")
            source = args.path
    except OSError as exc:
        print(f"actions-guard: cannot read input: {exc}", file=sys.stderr)
        return 2

    result = audit(text)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_text(result, source))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold
           for f in result["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
