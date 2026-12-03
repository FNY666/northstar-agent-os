"""Tests for the join between a real attack run and the DAST ledger.

The ledger used to book "host-reported observations" with nothing on the other
end of the pipe. These tests pin that the pipe now exists, and - more
importantly - that it is honest about what it does *not* carry.
"""

from __future__ import annotations

import unittest

from attack_engine import ATTACKS, run_against
from dast_join import (
    DastJoinError,
    book_crawl,
    join_manifest,
    observations_for,
    register_attacks,
    scan_range,
)
from dast_scanner import CATEGORIES, DASTScanner


def _scanner() -> DASTScanner:
    scanner = DASTScanner()
    register_attacks(scanner, seq_start=0)
    return scanner


class CategoryVocabularyTests(unittest.TestCase):
    def test_every_engine_category_is_expressible_by_the_ledger(self) -> None:
        """A finding filed under a category the report cannot name disappears."""

        missing = sorted({a.category for a in ATTACKS} - set(CATEGORIES))
        self.assertEqual(missing, [], f"ledger cannot name: {missing}")

    def test_the_three_owasp_items_the_ledger_lacked_are_now_present(self) -> None:
        for category in ("insecure-design", "integrity-failure", "vulnerable-component"):
            with self.subTest(category=category):
                self.assertIn(category, CATEGORIES)

    def test_registering_attacks_loads_all_ten(self) -> None:
        scanner = _scanner()
        self.assertEqual(len(scanner.attack_ids()), 10)


class JoiningAVulnerableRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_against("vulnerable")

    def test_every_hit_is_booked(self) -> None:
        observations = observations_for(self.report)
        self.assertEqual(len(observations), 10)
        self.assertEqual(
            sorted(row["attack_id"] for row in observations),
            sorted(r.attack_id for r in self.report.hits),
        )

    def test_the_ledger_ends_up_with_ten_findings(self) -> None:
        scanner = _scanner()
        _, scan = scan_range(scanner, self.report, seq=100)
        self.assertEqual(len(scan.findings), 10)
        self.assertEqual(scan.pages_scanned, 10)

    def test_a_booked_finding_keeps_its_severity_from_the_template(self) -> None:
        scanner = _scanner()
        _, scan = scan_range(scanner, self.report, seq=100)
        severities = {f.attack_id: f.severity for f in scan.findings}
        expected = {a.attack_id: a.severity for a in ATTACKS}
        self.assertEqual(severities, expected)

    def test_evidence_is_a_digest_not_the_raw_response(self) -> None:
        """The ledger keeps a pin; the response body stays out of it."""

        scanner = _scanner()
        _, scan = scan_range(scanner, self.report, seq=100)
        for finding in scan.findings:
            with self.subTest(attack=finding.attack_id):
                self.assertTrue(finding.evidence_digest.startswith("sha256:"))
                self.assertNotIn("<script>", finding.evidence_digest)
                self.assertNotIn("loopback-internal", finding.evidence_digest)


class JoiningAPatchedRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_against("patched")

    def test_a_clean_run_books_no_findings(self) -> None:
        scanner = _scanner()
        _, scan = scan_range(scanner, self.report, seq=100)
        self.assertEqual(scan.findings, ())

    def test_the_crawl_still_books_every_page(self) -> None:
        """A clean result must show the pages were probed, not skipped."""

        scanner = _scanner()
        crawl_id = book_crawl(scanner, self.report, seq=100)
        crawl = scanner.crawl_record(crawl_id)
        self.assertEqual(len(crawl.pages), 10)


class MissesAreNotBookedTests(unittest.TestCase):
    """The lossy direction: a miss becomes nothing, and that is deliberate."""

    def test_observations_cover_only_hits(self) -> None:
        report = run_against("patched")
        self.assertEqual(observations_for(report), ())
        self.assertEqual(len(report.results), 10)  # every probe still ran

    def test_the_manifest_says_how_many_misses_were_dropped(self) -> None:
        """A reader must be able to see the difference between 'clean' and
        'nothing ran' - the join reports both counts."""

        vulnerable = join_manifest(run_against("vulnerable"))
        self.assertEqual(vulnerable["probes"], 10)
        self.assertEqual(vulnerable["booked_observations"], 10)
        self.assertEqual(vulnerable["deliberately_unbooked_misses"], 0)

    def test_a_partial_run_reports_a_partial_count(self) -> None:
        report = run_against("vulnerable", attacks=["owasp-a10-ssrf"])
        manifest = join_manifest(report)
        self.assertEqual(manifest["probes"], 1)
        self.assertEqual(manifest["booked_observations"], 1)
        self.assertTrue(manifest["join_digest"].startswith("sha256:"))


class DisciplineTests(unittest.TestCase):
    def test_booking_without_a_registered_attack_refuses(self) -> None:
        """An unregistered attack id is how a finding would silently vanish."""

        report = run_against("vulnerable", attacks=["owasp-a10-ssrf"])
        with self.assertRaises(Exception):
            scan_range(DASTScanner(), report, seq=100)

    def test_the_ledger_rejects_a_duplicate_pair_within_one_pass(self) -> None:
        """Dedup is per attack() call: the same (page, attack) twice in one
        pass is a bookkeeping bug, while a second *pass* reporting the same
        finding is a re-scan and perfectly normal."""

        report = run_against("vulnerable", attacks=["owasp-a10-ssrf"])
        scanner = _scanner()
        crawl_id = book_crawl(scanner, report, seq=100)
        rows = observations_for(report)
        doubled = rows + rows
        with self.assertRaises(Exception):
            scanner.attack(crawl_id, 101, doubled)

    def test_a_second_pass_may_report_the_same_finding(self) -> None:
        report = run_against("vulnerable", attacks=["owasp-a10-ssrf"])
        scanner = _scanner()
        crawl_id = book_crawl(scanner, report, seq=100)
        rows = observations_for(report)
        scanner.attack(crawl_id, 101, rows)
        again = scanner.attack(crawl_id, 102, rows)
        self.assertEqual(len(again.findings), len(rows))


if __name__ == "__main__":
    unittest.main()
