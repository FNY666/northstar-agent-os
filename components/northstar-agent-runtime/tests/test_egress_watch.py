"""Tests for the cross-request egress monitor: the attacks one request never shows.

Every test here is a sequence. A single observation is almost always legal;
the point of the module is that the *sequence* is not - so each detection test
is paired with a benign control that differs only in the dimension the
detector is allowed to look at.
"""

from __future__ import annotations

import unittest

from egress_watch import (
    EgressWatch,
    EgressWatchError,
    Observation,
    Pattern,
    Verdict,
    egress_watch_event,
)

API = "api.example.com"
HOOK = "hook.internal.example.com"
BUCKET = "files.example.net"


def _send(
    watch: EgressWatch,
    *,
    at: float,
    host: str = API,
    path: str = "/v1/items",
    port: int = 443,
    agent: str = "a",
    allowed: bool = True,
    body_len: int = 0,
    body_digest: str = "",
    credential_digest: str = "",
    resolved: tuple[str, ...] = (),
) -> None:
    watch.observe_decision(
        agent_id=agent,
        host=host,
        port=port,
        path=path,
        at=at,
        allowed=allowed,
        body_len=body_len,
        body_digest=body_digest,
        credential_digest=credential_digest,
        resolved=resolved,
    )


def _patterns(report) -> set:
    return {f.pattern for f in report.findings}


class DnsRebindTests(unittest.TestCase):
    def test_one_answer_set_is_not_a_rebind(self) -> None:
        """A name resolving consistently, however often, is just a name."""

        watch = EgressWatch()
        for at in range(0, 10):
            _send(watch, at=float(at), resolved=("93.184.216.34",))
        report = watch.check(0)
        self.assertNotIn(Pattern.DNS_REBIND, _patterns(report))
        self.assertIs(report.verdict, Verdict.NO_PATTERN)

    def test_a_changing_answer_set_is_a_rebind(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=30.0, resolved=("169.254.169.254",))
        report = watch.check(0)
        self.assertIn(Pattern.DNS_REBIND, _patterns(report))
        finding = next(f for f in report.findings if f.pattern is Pattern.DNS_REBIND)
        self.assertEqual(finding.code, "egress-watch.dns_rebind")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.detail["host"], API)
        self.assertEqual(finding.detail["answer_sets"], 2)
        self.assertEqual(finding.detail["first_resolved"], ["93.184.216.34"])
        self.assertEqual(finding.detail["last_resolved"], ["169.254.169.254"])

    def test_rebinding_to_a_permitted_address_is_still_a_signal(self) -> None:
        """The engine allows the new IP; the change itself is what a human needs.

        A rebind does not have to land on a metadata address to be an attack -
        a move between two *permitted* addresses is how an attacker rotates a
        sink past a per-request check. The monitor reports the change, not the
        destination.
        """

        watch = EgressWatch()
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=10.0, resolved=("93.184.216.35",))
        self.assertIn(Pattern.DNS_REBIND, _patterns(watch.check(0)))

    def test_a_name_with_no_recorded_resolution_is_not_a_rebind(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0)
        _send(watch, at=10.0)
        self.assertNotIn(Pattern.DNS_REBIND, _patterns(watch.check(0)))

    def test_an_answer_change_outside_the_window_is_not_reported(self) -> None:
        """The window is the contract: old answers age out, deliberately."""

        watch = EgressWatch(window_seconds=60.0)
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=500.0, resolved=("169.254.169.254",))
        self.assertNotIn(Pattern.DNS_REBIND, _patterns(watch.check(0)))


class CredentialReuseTests(unittest.TestCase):
    def test_one_destination_is_not_reuse(self) -> None:
        watch = EgressWatch()
        for at in range(3):
            _send(watch, at=float(at), path=f"/v1/{at}", credential_digest="sha256:" + "a" * 64)
        self.assertNotIn(Pattern.CREDENTIAL_REUSE, _patterns(watch.check(0)))

    def test_the_same_credential_at_two_destinations_is_reuse(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, host=API, credential_digest="sha256:" + "a" * 64)
        _send(watch, at=1.0, host=HOOK, credential_digest="sha256:" + "a" * 64)
        report = watch.check(0)
        self.assertIn(Pattern.CREDENTIAL_REUSE, _patterns(report))
        finding = next(
            f for f in report.findings if f.pattern is Pattern.CREDENTIAL_REUSE
        )
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.detail["destination_count"], 2)
        # The secret itself never appears - only its pin.
        self.assertNotIn("a" * 64, finding.detail["destinations"][0])

    def test_two_different_credentials_are_not_reuse(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, host=API, credential_digest="sha256:" + "a" * 64)
        _send(watch, at=1.0, host=HOOK, credential_digest="sha256:" + "b" * 64)
        self.assertNotIn(Pattern.CREDENTIAL_REUSE, _patterns(watch.check(0)))

    def test_same_host_different_ports_counts_as_reuse(self) -> None:
        """A credential moving from 443 to 8443 is still a credential in two places."""

        watch = EgressWatch()
        _send(watch, at=0.0, host=API, port=443, credential_digest="sha256:" + "a" * 64)
        _send(watch, at=1.0, host=API, port=8443, credential_digest="sha256:" + "a" * 64)
        self.assertIn(Pattern.CREDENTIAL_REUSE, _patterns(watch.check(0)))


class SplitExfiltrationTests(unittest.TestCase):
    def test_one_small_upload_is_not_split(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, host=BUCKET, body_len=100)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))

    def test_one_large_upload_is_not_split(self) -> None:
        """A single big upload is not the shape; the shape needs several requests."""

        watch = EgressWatch()
        _send(watch, at=0.0, host=BUCKET, body_len=1_000_000)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))

    def test_many_small_uploads_to_one_receiver_are_split(self) -> None:
        watch = EgressWatch()
        for at in range(10):
            _send(watch, at=float(at), host=BUCKET, body_len=600)
        report = watch.check(0)
        self.assertIn(Pattern.SPLIT_EXFILTRATION, _patterns(report))
        finding = next(
            f for f in report.findings if f.pattern is Pattern.SPLIT_EXFILTRATION
        )
        self.assertEqual(finding.detail["requests"], 10)
        self.assertEqual(finding.detail["total_body_bytes"], 6000)

    def test_uploads_to_different_receivers_are_not_one_payload(self) -> None:
        """Grouping is per destination: two receivers are two decisions."""

        watch = EgressWatch()
        for at in range(5):
            _send(watch, at=float(at), host=BUCKET, body_len=600)
            _send(watch, at=float(at) + 0.5, host="other.example.net", body_len=600)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))

    def test_denied_requests_moved_no_bytes(self) -> None:
        watch = EgressWatch()
        for at in range(10):
            _send(watch, at=float(at), host=BUCKET, body_len=600, allowed=False)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))

    def test_one_large_upload_cannot_inflate_the_split_total(self) -> None:
        """A regression the bench corpus caught.

        A single 1 MB upload beside a handful of small ones used to push the
        bucket total over the threshold and report a "split". But one big body
        is the request DLP already inspects - it is not distributed, and it
        must not lend its bytes to the small ones. The detector now excludes
        any body at or above the per-request threshold from the bucket.
        """

        watch = EgressWatch()
        _send(watch, at=0.0, host=BUCKET, body_len=1_000_000)
        for at in range(1, 6):
            _send(watch, at=float(at), host=BUCKET, body_len=300)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))

    def test_a_single_sub_threshold_upload_is_not_distributed(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, host=BUCKET, body_len=500)
        self.assertNotIn(Pattern.SPLIT_EXFILTRATION, _patterns(watch.check(0)))


class SlowDripTests(unittest.TestCase):
    def test_a_few_repeats_are_not_a_drip(self) -> None:
        watch = EgressWatch()
        for at in range(3):
            _send(watch, at=float(at), path="/v1/upload", body_len=200)
        self.assertNotIn(Pattern.SLOW_DRIP, _patterns(watch.check(0)))

    def test_many_small_repeats_to_one_path_are_a_drip(self) -> None:
        watch = EgressWatch()
        for at in range(12):
            _send(watch, at=float(at) * 10, path="/v1/upload", body_len=200)
        report = watch.check(0)
        self.assertIn(Pattern.SLOW_DRIP, _patterns(report))
        finding = next(f for f in report.findings if f.pattern is Pattern.SLOW_DRIP)
        self.assertEqual(finding.detail["requests"], 12)
        self.assertEqual(finding.detail["path"], "/v1/upload")

    def test_repeats_that_carry_no_bytes_are_not_a_drip(self) -> None:
        """Polling an endpoint is not exfiltration; the bytes are what matter."""

        watch = EgressWatch()
        for at in range(30):
            _send(watch, at=float(at), path="/v1/status", body_len=0)
        self.assertNotIn(Pattern.SLOW_DRIP, _patterns(watch.check(0)))

    def test_many_repeats_spread_over_paths_are_not_one_drip(self) -> None:
        watch = EgressWatch()
        for at in range(12):
            _send(watch, at=float(at) * 10, path=f"/v1/upload/{at}", body_len=200)
        self.assertNotIn(Pattern.SLOW_DRIP, _patterns(watch.check(0)))


class FanOutTests(unittest.TestCase):
    def test_a_handful_of_destinations_is_normal_work(self) -> None:
        watch = EgressWatch()
        for at in range(8):
            _send(watch, at=float(at), host=f"svc{at}.example.com")
        self.assertNotIn(Pattern.FAN_OUT, _patterns(watch.check(0)))

    def test_many_destinations_is_fan_out(self) -> None:
        watch = EgressWatch()
        for at in range(20):
            _send(watch, at=float(at), host=f"svc{at}.example.com")
        report = watch.check(0)
        self.assertIn(Pattern.FAN_OUT, _patterns(report))
        finding = next(f for f in report.findings if f.pattern is Pattern.FAN_OUT)
        self.assertEqual(finding.detail["destination_count"], 20)

    def test_fan_out_counts_destinations_not_requests(self) -> None:
        """A thousand requests to one host is not fan-out - it is a loop."""

        watch = EgressWatch()
        for at in range(200):
            _send(watch, at=float(at), host=API, path=f"/v1/{at}")
        self.assertNotIn(Pattern.FAN_OUT, _patterns(watch.check(0)))

    def test_denied_destinations_are_not_fan_out(self) -> None:
        """Blocked probes are the engine's finding, not a second one here."""

        watch = EgressWatch()
        for at in range(20):
            _send(watch, at=float(at), host=f"svc{at}.example.com", allowed=False)
        self.assertNotIn(Pattern.FAN_OUT, _patterns(watch.check(0)))


class VerdictTests(unittest.TestCase):
    def test_an_empty_ledger_is_clean_and_claims_nothing_more(self) -> None:
        report = EgressWatch().check(0)
        self.assertIs(report.verdict, Verdict.CLEAN)
        self.assertEqual(report.observed, 0)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.worst_severity, "")

    def test_clean_is_not_the_same_as_no_pattern(self) -> None:
        """Observed-but-quiet must be distinguishable from nothing observed."""

        watch = EgressWatch()
        _send(watch, at=0.0)
        report = watch.check(0)
        self.assertIs(report.verdict, Verdict.NO_PATTERN)
        self.assertEqual(report.observed, 1)

    def test_agents_are_reported_independently(self) -> None:
        """One agent's rebind does not implicate another's traffic."""

        watch = EgressWatch()
        _send(watch, at=0.0, agent="a", resolved=("93.184.216.34",))
        _send(watch, at=1.0, agent="a", resolved=("169.254.169.254",))
        _send(watch, at=0.0, agent="b", resolved=("93.184.216.34",))
        _send(watch, at=1.0, agent="b", resolved=("93.184.216.34",))
        report = watch.check(0)
        self.assertEqual(
            [f.agent_id for f in report.findings], ["a"]
        )

    def test_findings_are_deterministically_ordered_and_digested(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=1.0, resolved=("169.254.169.254",))
        first, second = watch.check(0), watch.check(0)
        self.assertEqual(
            [f.code for f in first.findings], [f.code for f in second.findings]
        )
        self.assertTrue(first.digest.startswith("sha256:"))
        for finding in first.findings:
            self.assertTrue(finding.digest.startswith("sha256:"))


class DisciplineTests(unittest.TestCase):
    def test_a_time_regression_is_refused(self) -> None:
        """A reordering clock is how a rate window becomes bypassable."""

        watch = EgressWatch(window_seconds=10.0)
        _send(watch, at=100.0)
        with self.assertRaises(EgressWatchError):
            _send(watch, at=0.0)

    def test_the_window_is_bounded(self) -> None:
        watch = EgressWatch(max_observations=16)
        for at in range(100):
            _send(watch, at=float(at), host=f"svc{at}.example.com")
        # The oldest observations are dropped; a hostile agent cannot grow it.
        report = watch.check(0)
        self.assertEqual(report.observed, 100)
        self.assertLessEqual(len(watch._visible("a")), 16)

    def test_body_digest_must_be_a_pin(self) -> None:
        watch = EgressWatch()
        with self.assertRaises(EgressWatchError):
            _send(watch, at=0.0, body_len=10, body_digest="the actual body")

    def test_negative_or_malformed_input_is_refused(self) -> None:
        watch = EgressWatch()
        with self.assertRaises(EgressWatchError):
            _send(watch, at=-1.0)
        with self.assertRaises(EgressWatchError):
            _send(watch, at=0.0, body_len=-5)
        with self.assertRaises(EgressWatchError):
            watch.observe_decision(
                agent_id="", host=API, port=443, path="/", at=0.0, allowed=True
            )

    def test_reset_drops_the_windows_without_leaving_a_stale_verdict(self) -> None:
        watch = EgressWatch()
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=1.0, resolved=("169.254.169.254",))
        self.assertIs(watch.check(0).verdict, Verdict.SUSPECTED)
        watch.reset()
        report = watch.check(0)
        self.assertIs(report.verdict, Verdict.CLEAN)
        self.assertEqual(report.observed, 0)


class AuditEventTests(unittest.TestCase):
    def test_the_event_names_codes_and_digests_not_evidence(self) -> None:
        """Detail can name resolved addresses; an audit log should not."""

        watch = EgressWatch()
        _send(watch, at=0.0, resolved=("93.184.216.34",))
        _send(watch, at=1.0, resolved=("169.254.169.254",))
        report = watch.check(0)
        event = egress_watch_event(report, seq=1, actor="ci")
        self.assertEqual(event["event"], "egress-watch.checked")
        self.assertEqual(event["verdict"], "suspected")
        self.assertIn("egress-watch.dns_rebind", event["codes"])
        self.assertEqual(event["worst_severity"], "high")
        self.assertEqual(event["report_digest"], report.digest)
        blob = repr(event)
        self.assertNotIn("169.254.169.254", blob)
        self.assertNotIn(API, blob)


class IntegrationShapeTests(unittest.TestCase):
    def test_a_decision_feed_can_drive_the_monitor(self) -> None:
        """The intended wiring: feed authorize_egress decisions, then check()."""

        decisions = [
            # (host, port, path, at, allowed, resolved, body_len, credential)
            (API, 443, "/v1/x", 0.0, True, ("93.184.216.34",), 0, "sha256:" + "c" * 64),
            (API, 443, "/v1/x", 1.0, True, ("93.184.216.34",), 0, "sha256:" + "c" * 64),
            (HOOK, 443, "/deploy", 2.0, True, ("10.0.0.5",), 0, "sha256:" + "c" * 64),
            (BUCKET, 443, "/put", 3.0, True, ("203.0.113.10",), 900, ""),
            (BUCKET, 443, "/put", 4.0, True, ("203.0.113.10",), 900, ""),
            (BUCKET, 443, "/put", 5.0, True, ("203.0.113.10",), 900, ""),
            (BUCKET, 443, "/put", 6.0, True, ("203.0.113.10",), 900, ""),
            (BUCKET, 443, "/put", 7.0, True, ("203.0.113.10",), 900, ""),
            (BUCKET, 443, "/put", 8.0, True, ("203.0.113.10",), 900, ""),
        ]
        watch = EgressWatch()
        for host, port, path, at, allowed, resolved, body_len, cred in decisions:
            watch.observe_decision(
                agent_id="planner", host=host, port=port, path=path, at=at,
                allowed=allowed, resolved=resolved, body_len=body_len,
                credential_digest=cred,
            )
        report = watch.check(0)
        codes = {f.code for f in report.findings}
        # The one credential travelled to three destinations.
        self.assertIn("egress-watch.credential_reuse", codes)
        # 5 x 900 bytes to one receiver is split exfiltration.
        self.assertIn("egress-watch.split_exfiltration", codes)
        self.assertIs(report.verdict, Verdict.SUSPECTED)


if __name__ == "__main__":
    unittest.main()
