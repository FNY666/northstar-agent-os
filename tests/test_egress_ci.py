"""Egress must have its own fail-closed Linux CI gate, not just a Makefile entry."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class EgressCITests(unittest.TestCase):
    def test_production_service_requires_signing_and_persists_receipts(self):
        unit = (ROOT / 'components/northstar-egress-sidecar/egress-sidecar.service').read_text()
        self.assertRegex(unit, r'(?m)^EnvironmentFile=/etc/northstar-egress/signing\.env$')
        self.assertRegex(unit, r'(?m)^StateDirectory=northstar-egress$')
        self.assertRegex(unit, r'(?m)^Environment=NORTHSTAR_EGRESS_FEED=/var/lib/northstar-egress/receipts\.jsonl$')
        self.assertRegex(unit, r'(?m)^Environment=NORTHSTAR_EGRESS_TRUSTED_KEYS=/etc/northstar-egress/trusted-public-keys\.json$')

    def test_egress_suite_has_an_independent_linux_job(self):
        workflow = (ROOT / '.github/workflows/test.yml').read_text()
        match = re.search(r'^  egress-sidecar:\n(.*?)(?=^  [\w-]+:\n|\Z)', workflow, re.M | re.S)
        self.assertIsNotNone(match, 'egress has no independent CI job')
        job = match.group(1)
        self.assertIn('runs-on: ubuntu-latest', job)
        self.assertIn('timeout-minutes: 5', job)
        self.assertIn('working-directory: components/northstar-egress-sidecar', job)
        self.assertIn('python -m py_compile *.py tests/test_*.py', job)
        self.assertIn("python -m unittest discover -s tests -p 'test_*.py' -v", job)
        self.assertNotRegex(job, r'continue-on-error|\|\|\s*(?:true|:)|--skip|--exclude')
        # The actions are pinned to a commit SHA, not to a tag: a tag is a
        # moving name, so `actions/checkout@v4` names whatever commit the
        # tag points at on the day the job starts.  The assertion is on the
        # ACTION and the SHAPE of the ref, not on one particular SHA --
        # pinning the workflow to a release must not mean freezing it
        # here too, or the two move apart.
        self.assertRegex(job, r'uses: actions/checkout@[0-9a-f]{40}')
        self.assertRegex(job, r'uses: actions/setup-python@[0-9a-f]{40}')


if __name__ == '__main__':
    unittest.main()
