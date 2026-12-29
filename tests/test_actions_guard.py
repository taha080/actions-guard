"""Tests for actions_guard. Run: python -m unittest discover -s tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from actions_guard import audit  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def rules(text):
    return [f["rule"] for f in audit(text)["findings"]]


class TestExamples(unittest.TestCase):
    def test_safe_example_is_clean(self):
        text = (ROOT / "examples" / "safe.yml").read_text()
        result = audit(text)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["grade"], "A")

    def test_risky_example_flags_the_classics(self):
        text = (ROOT / "examples" / "risky.yml").read_text()
        found = rules(text)
        for expected in ("AG101", "AG102", "AG104", "AG106", "AG107",
                         "AG109", "AG111", "AG112", "AG113"):
            self.assertIn(expected, found)
        self.assertLess(audit(text)["score"], 40)


class TestPinning(unittest.TestCase):
    def test_branch_pin_is_error(self):
        self.assertIn("AG102", rules("steps:\n  - uses: actions/checkout@main\n"))

    def test_tag_pin_is_info(self):
        result = audit("permissions:\n  contents: read\nsteps:\n"
                       "  - uses: actions/checkout@v4\n")
        ag102 = [f for f in result["findings"] if f["rule"] == "AG102"]
        self.assertEqual(len(ag102), 1)
        self.assertEqual(ag102[0]["severity"], "info")

    def test_sha_pin_is_clean(self):
        text = ("permissions:\n  contents: read\nsteps:\n"
                "  - uses: actions/checkout@"
                "11bd71901bbe5b1630ceea73d27597364c9af683\n")
        self.assertNotIn("AG102", rules(text))

    def test_missing_ref_is_error(self):
        self.assertIn("AG102", rules("steps:\n  - uses: some-org/action\n"))

    def test_local_action_is_not_flagged(self):
        self.assertNotIn("AG102", rules("steps:\n  - uses: ./.github/actions/build\n"))

    def test_docker_latest_is_flagged(self):
        self.assertIn("AG103", rules("steps:\n  - uses: docker://alpine:latest\n"))


class TestInjection(unittest.TestCase):
    def test_issue_title_in_run_is_error(self):
        text = 'steps:\n  - run: echo "${{ github.event.issue.title }}"\n'
        self.assertIn("AG109", rules(text))

    def test_title_via_env_is_clean(self):
        text = ("steps:\n  - env:\n"
                "      TITLE: ${{ github.event.issue.title }}\n"
                '    run: echo "$TITLE"\n')
        self.assertNotIn("AG109", rules(text))

    def test_input_in_run_is_warning(self):
        text = "steps:\n  - run: ./deploy.sh ${{ inputs.environment }}\n"
        self.assertIn("AG110", rules(text))

    def test_block_scalar_run_is_scanned(self):
        text = ("steps:\n  - run: |\n"
                '      echo "${{ github.event.comment.body }}"\n')
        self.assertIn("AG109", rules(text))


class TestPermissionsAndTriggers(unittest.TestCase):
    def test_write_all_is_error(self):
        self.assertIn("AG104", rules("permissions: write-all\n"))

    def test_missing_permissions_is_warning(self):
        self.assertIn("AG114", rules("on: push\njobs:\n  a:\n"))

    def test_contents_write_is_info(self):
        text = "permissions:\n  contents: write\n"
        self.assertIn("AG105", rules(text))

    def test_pwn_request_is_error(self):
        text = ("on:\n  pull_request_target:\nsteps:\n"
                "  - uses: actions/checkout@v4\n"
                "    with:\n"
                "      ref: ${{ github.event.pull_request.head.sha }}\n")
        self.assertIn("AG106", rules(text))

    def test_head_checkout_without_target_is_not_ag106(self):
        text = ("on:\n  pull_request:\nsteps:\n"
                "  - uses: actions/checkout@v4\n"
                "    with:\n"
                "      ref: ${{ github.event.pull_request.head.sha }}\n")
        self.assertNotIn("AG106", rules(text))


class TestSecretsAndShell(unittest.TestCase):
    def test_hardcoded_token_flagged_and_hidden(self):
        fake = "ghp_" + "A" * 36
        result = audit(f"env:\n  TOKEN: {fake}\n")
        self.assertIn("AG108", [f["rule"] for f in result["findings"]])
        self.assertNotIn(fake, str(result))

    def test_secret_echo_is_error(self):
        text = 'steps:\n  - run: echo "${{ secrets.TOKEN }}"\n'
        self.assertIn("AG111", rules(text))

    def test_curl_pipe_bash_is_warning(self):
        text = "steps:\n  - run: curl https://x.example/i.sh | bash\n"
        self.assertIn("AG112", rules(text))

    def test_chmod_777_is_warning(self):
        self.assertIn("AG113", rules("steps:\n  - run: chmod 777 app\n"))


class TestHygiene(unittest.TestCase):
    def test_self_hosted_is_warning(self):
        text = "jobs:\n  build:\n    runs-on: [self-hosted]\n"
        self.assertIn("AG107", rules(text))

    def test_missing_timeout_is_info(self):
        text = ("permissions:\n  contents: read\njobs:\n  build:\n"
                "    runs-on: ubuntu-latest\n")
        self.assertIn("AG115", rules(text))

    def test_line_numbers_are_reported(self):
        text = "name: x\non: push\npermissions: write-all\n"
        ag104 = [f for f in audit(text)["findings"] if f["rule"] == "AG104"]
        self.assertEqual(ag104[0]["line"], 3)


if __name__ == "__main__":
    unittest.main()
