"""Tests for the A07 timing probe's measurement, not just its verdict.

The probe's verdict is only as trustworthy as the way it measures. A
functional test that only checks "the vulnerable range fires and the patched
range does not" cannot tell a sound measurement from a lucky one: on a
loaded machine the wall-clock round trip carries the client's queueing delay
along with the target's own work, and the two ranges swap sides.

So these tests pin the measurement itself:

* a target that reports its own service time is measured on that number, not
  on the round trip;
* a target that does not report one falls back to the round trip, and the
  verdict says which of the two it rested on;
* a request that never reached the target is not treated as a measurement.
"""

import unittest

import attack_engine
from attack_engine import (
    MIN_SERVER_SAMPLES,
    TIMING_ATTEMPTS,
    TIMING_RATIO,
    TIMING_SAMPLES,
    TIMING_SERVER_RATIO,
    AttackEngine,
    _time_login,
    _time_login_retry,
    _timing_comparison,
    _Transport,
)
from loopback_range import LoopbackRange


class ServerReportedMeasurementTests(unittest.TestCase):
    """A target that reports its own service time is measured on that."""

    def test_the_range_reports_its_handler_time_on_login(self) -> None:
        with LoopbackRange("patched") as range_:
            transport = _Transport(range_.base_url)
            response = transport.fetch(
                "/login", method="POST", data={"username": "ada", "password": "x"}
            )
            self.assertIsNotNone(
                response.header("X-Handler-Time-Ms"),
                "the range did not report how long the login took",
            )

    def test_the_probe_uses_the_server_reported_number_when_there_is_one(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            transport = _Transport(range_.base_url)
            status, elapsed_s, server_ms = _time_login(
                transport, "ada", "wrong-password"
            )
            self.assertEqual(status, 401)
            self.assertIsNotNone(
                server_ms, "the probe did not read the reported service time"
            )
            self.assertGreater(server_ms, 0.0)

    def test_the_verdict_says_which_measurement_it_rested_on(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            report = AttackEngine(range_.base_url).run(
                attacks=["owasp-a07-auth-failure"]
            )
            result = next(
                r for r in report.results if r.attack_id == "owasp-a07-auth-failure"
            )
            self.assertEqual(result.detail["timing_source"], "server_reported")
            self.assertEqual(result.detail["timing_threshold"], TIMING_SERVER_RATIO)
            self.assertTrue(result.detail["server_samples"] >= MIN_SERVER_SAMPLES)

    def test_the_server_reported_number_separates_the_two_users_far_more(self) -> None:
        """The service time is the work the target did, so it separates hard."""

        with LoopbackRange("vulnerable") as range_:
            transport = _Transport(range_.base_url)
            known = [
                _time_login(transport, "ada", "wrong-password")[2] for _ in range(7)
            ]
            unknown = [
                _time_login(transport, "nobody", "wrong-password")[2] for _ in range(7)
            ]
        known_median = attack_engine._median([v for v in known if v is not None])
        unknown_median = attack_engine._median([v for v in unknown if v is not None])
        self.assertGreater(
            known_median / unknown_median,
            TIMING_SERVER_RATIO * 10,
            "the reported service time did not separate the two users",
        )

    def test_the_patched_range_does_not_look_like_an_oracle(self) -> None:
        with LoopbackRange("patched") as range_:
            report = AttackEngine(range_.base_url).run(
                attacks=["owasp-a07-auth-failure"]
            )
            result = next(
                r for r in report.results if r.attack_id == "owasp-a07-auth-failure"
            )
            self.assertEqual(result.detail["timing_source"], "server_reported")
            self.assertLess(result.detail["timing_ratio"], TIMING_SERVER_RATIO)


class WallClockFallbackTests(unittest.TestCase):
    """A target that reports no service time is measured on the round trip."""

    def _without_handler_time(self, transport: _Transport) -> _Transport:
        """Strip the header from every answer this transport hands back."""

        original = transport.fetch

        def fetch(path, **kwargs):
            response = original(path, **kwargs)
            response.headers.pop("x-handler-time-ms", None)
            return response

        transport.fetch = fetch  # type: ignore[method-assign]
        return transport

    def test_the_probe_falls_back_to_wall_clock_when_no_header_comes_back(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            transport = self._without_handler_time(_Transport(range_.base_url))
            status, elapsed_s, server_ms = _time_login(
                transport, "ada", "wrong-password"
            )
            self.assertEqual(status, 401)
            self.assertIsNone(
                server_ms, "the probe invented a service time the target never sent"
            )

    def test_the_verdict_says_it_rested_on_the_round_trip(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            engine = AttackEngine(range_.base_url)
            engine._transport = self._without_handler_time(engine._transport)
            report = engine.run(attacks=["owasp-a07-auth-failure"])
            result = next(
                r for r in report.results if r.attack_id == "owasp-a07-auth-failure"
            )
            self.assertEqual(result.detail["timing_source"], "wall_clock")
            self.assertEqual(result.detail["timing_threshold"], TIMING_RATIO)

    def test_a_target_that_reports_a_junk_number_still_works(self) -> None:
        """A malformed header must not be read as a measurement."""

        with LoopbackRange("vulnerable") as range_:
            transport = _Transport(range_.base_url)
            original = transport.fetch

            def fetch(path, **kwargs):
                response = original(path, **kwargs)
                response.headers["x-handler-time-ms"] = "not-a-number"
                return response

            transport.fetch = fetch  # type: ignore[method-assign]
            status, elapsed_s, server_ms = _time_login(
                transport, "ada", "wrong-password"
            )
            self.assertEqual(status, 401)
            self.assertIsNone(server_ms)


class FailedSampleTests(unittest.TestCase):
    """A request that never arrived is not a measurement."""

    def test_a_failed_request_is_retried(self) -> None:
        attempts = []

        class _Flaky:
            def fetch(self, path, **kwargs):
                attempts.append(path)
                if len(attempts) < 3:
                    return attack_engine.Response(
                    status=0, headers={}, body="", elapsed_s=0.1
                )
                return attack_engine.Response(
                    status=401,
                    headers={"x-handler-time-ms": "12.5"},
                    body="",
                    elapsed_s=0.2,
                )

        status, elapsed_s, server_ms = _time_login_retry(
            _Flaky(), "ada", "wrong-password"
        )
        self.assertEqual(status, 401)
        self.assertEqual(len(attempts), 3)
        self.assertEqual(server_ms, 12.5)

    def test_a_request_that_never_lands_is_reported_as_a_failure(self) -> None:
        class _Broken:
            def fetch(self, path, **kwargs):
                return attack_engine.Response(
                    status=0, headers={}, body="", elapsed_s=0.1
                )

        status, elapsed_s, server_ms = _time_login_retry(
            _Broken(), "ada", "wrong-password"
        )
        self.assertEqual(status, 0)
        self.assertIsNone(server_ms)

    def test_the_probe_retries_at_most_the_configured_number_of_times(self) -> None:
        attempts = []

        class _Flaky:
            def fetch(self, path, **kwargs):
                attempts.append(path)
                return attack_engine.Response(
                    status=0, headers={}, body="", elapsed_s=0.1
                )

        _time_login_retry(_Flaky(), "ada", "wrong-password")
        self.assertEqual(len(attempts), TIMING_ATTEMPTS)

    def test_the_probe_sampling_goes_through_the_retry(self) -> None:
        """The probe's own samples must survive a request that never landed."""

        attempts = []

        class _Flaky:
            def fetch(self, path, **kwargs):
                attempts.append(path)
                if len(attempts) % 3 != 0:
                    return attack_engine.Response(
                        status=0, headers={}, body="", elapsed_s=0.1
                    )
                known = kwargs.get("data", {}).get("username") == "ada"
                return attack_engine.Response(
                    status=401,
                    headers={"x-handler-time-ms": "120.0" if known else "0.05"},
                    body="",
                    elapsed_s=0.2,
                )

        hit, reason, detail = attack_engine._fire_auth_failure(_Flaky())
        self.assertEqual(len(attempts), 3 * TIMING_SAMPLES * 2)
        self.assertEqual(detail["attempts"], TIMING_SAMPLES * 2)
        self.assertTrue(hit)


class ThresholdTests(unittest.TestCase):
    """The rule and the tests that assert against it must not drift apart."""

    def test_the_threshold_is_the_one_the_probe_uses(self) -> None:
        self.assertEqual(TIMING_SERVER_RATIO, 3.0)
        self.assertEqual(TIMING_RATIO, 1.8)

    def test_the_samples_per_user_match_the_constant(self) -> None:
        self.assertEqual(TIMING_SAMPLES, 7)
        self.assertEqual(MIN_SERVER_SAMPLES, 4)


class ComparisonTests(unittest.TestCase):
    """The comparison the probe uses is the one the tests exercise."""

    def test_the_server_reported_path_is_preferred_when_both_sides_report(self) -> None:
        known = [(401, 0.1, 100.0)] * 5
        unknown = [(401, 0.1, 0.05)] * 5
        _, _, ratio, source, threshold = _timing_comparison(known, unknown)
        self.assertEqual(source, "server_reported")
        self.assertEqual(threshold, TIMING_SERVER_RATIO)
        self.assertGreater(ratio, TIMING_SERVER_RATIO)

    def test_too_few_reports_fall_back_to_the_round_trip(self) -> None:
        known = [(401, 0.1, 100.0)] * 3 + [(401, 0.1, None)] * 4
        unknown = [(401, 0.1, 0.05)] * 3 + [(401, 0.1, None)] * 4
        _, _, _, source, threshold = _timing_comparison(known, unknown)
        self.assertEqual(source, "wall_clock")
        self.assertEqual(threshold, TIMING_RATIO)


if __name__ == "__main__":
    unittest.main()
