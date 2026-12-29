# actions-guard

**Audit a GitHub Actions workflow before you trust it.**

Workflows run with your repository token and your secrets. A workflow copied
from a blog can check out untrusted pull-request code under
`pull_request_target`, interpolate an issue title straight into a shell
command, echo a secret into the log, or pin a third-party action to a moving
branch that someone else can rewrite tomorrow. actions-guard reads the YAML
first and reports what it finds — with line numbers, a 0–100 score and a
grade.

**Live demo:** https://taha080.github.io/actions-guard/ — paste a workflow,
get the findings. Everything runs in your browser; nothing is uploaded.

## Quick start

No dependencies. Python 3.9+.

```bash
python actions_guard.py .github/workflows/ci.yml
python actions_guard.py --json workflow.yml
cat workflow.yml | python actions_guard.py -
python actions_guard.py --fail-on warning workflow.yml
```

Exit code is `1` when a finding at or above `--fail-on` (default: `error`)
is present, `2` when the input cannot be read, else `0` — so it drops
straight into CI as a gate.

Try the bundled examples:

```bash
python actions_guard.py examples/safe.yml    # 100/100, grade A
python actions_guard.py examples/risky.yml   # 0/100, grade F
```

## What it checks

| Rule | Severity | Finds |
| --- | --- | --- |
| AG101 | warning | `pull_request_target` trigger (runs with secrets + write token) |
| AG102 | error/info | Actions pinned to a moving branch, a movable tag, or no ref at all |
| AG103 | warning | Docker actions on a moving or missing image tag |
| AG104 | error | `permissions: write-all` |
| AG105 | info | Broad `contents`/`packages`/`id-token`/`actions: write` grants |
| AG106 | error | Checking out the PR head under `pull_request_target` (the "pwn request") |
| AG107 | warning | Self-hosted runners |
| AG108 | error | Hard-coded API keys / private keys (value never printed) |
| AG109 | error | Script injection: untrusted context interpolated into `run:` |
| AG110 | warning | Workflow inputs interpolated into `run:` |
| AG111 | error | Secrets echoed to the log |
| AG112 | warning | `curl … \| bash` installers |
| AG113 | warning | `chmod 777` |
| AG114 | warning | No `permissions:` block anywhere |
| AG115 | info | No `timeout-minutes` anywhere |

The scan is line-based (no YAML parser needed), so it also works on
workflow fragments. It is a first pass, not a proof: a clean score means
none of these known-dangerous patterns are present, not that the workflow
is safe in every way. In particular it cannot judge what a pinned action's
code actually does — pinning only guarantees it cannot change silently.

## Use it in CI

```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
- run: python actions_guard.py --fail-on warning .github/workflows/ci.yml
```

## Tech stack

- `actions_guard.py` — zero-dependency Python CLI (24 unit tests in `tests/`)
- `index.html` — the same rules as a single-file web tool (GitHub Pages)
- `examples/` — a safe workflow (100/100) and a risky one (0/100)

## Tests

```bash
python -m unittest discover -s tests -v
```

## Licence

MIT — see [LICENSE](LICENSE).

Built by Taha Ahsan.
