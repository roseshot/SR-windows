"""Deterministic pacing and evidence regressions; no sockets or real sleeps."""
from concurrent.futures import ThreadPoolExecutor
import unittest

from named_feedback import ConnectionPacer, MAX_TUNNELS, STARTS_PER_SECOND, WARMUP_NAMES, WORKERS, validate_feedback


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def evidence():
    counts = [3] * WORKERS
    completed = WARMUP_NAMES + sum(counts)
    return {
        "warmup_unique_names": WARMUP_NAMES,
        "sampled_tunnels_per_worker": counts,
        "sampled_named_tunnels": sum(counts),
        "concurrent_workers": WORKERS,
        "completed_unique_names": completed,
        "admitted_tunnels": completed,
        "connection_budget": MAX_TUNNELS,
        "start_rate_limit_per_second": STARTS_PER_SECOND,
        "admission_span_seconds": (completed - 1) / STARTS_PER_SECOND,
        "remote_unique_names": completed,
        "direct_dns_queries": 0,
        "adaptive_enabled": True,
        "exploration_configured": True,
        "server_stop_negative_control": "passed",
        "system_proxy_enabled": False,
    }


class NamedFeedbackTests(unittest.TestCase):
    def test_concurrent_admissions_share_one_rate_limit(self):
        clock = Clock()
        pacer = ConnectionPacer(clock, clock.sleep)
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            list(pool.map(lambda _: pacer.admit(), range(64)))
        self.assertEqual(pacer.issued, 64)
        self.assertEqual(pacer.span_seconds, 63 / STARTS_PER_SECOND)

    def test_idle_time_does_not_accumulate_burst_credit(self):
        clock = Clock()
        pacer = ConnectionPacer(clock, clock.sleep)
        pacer.admit()
        clock.now = 100.0
        pacer.admit()
        pacer.admit()
        self.assertEqual(clock.now, 100 + 1 / STARTS_PER_SECOND)

    def test_budget_exhaustion_fails_instead_of_skipping_work(self):
        clock = Clock()
        pacer = ConnectionPacer(clock, clock.sleep)
        for _ in range(MAX_TUNNELS):
            pacer.admit()
        with self.assertRaises(RuntimeError):
            pacer.admit()
        self.assertEqual(pacer.issued, MAX_TUNNELS)

    def test_complete_evidence(self):
        validate_feedback(evidence())

    def test_reject_inconsistent_or_missing_work(self):
        for key, value in [
            ("sampled_tunnels_per_worker", [0] + [3] * (WORKERS - 1)),
            ("sampled_named_tunnels", 1),
            ("admitted_tunnels", MAX_TUNNELS + 1),
            ("connection_budget", MAX_TUNNELS + 1),
            ("admission_span_seconds", 1),
            ("admission_span_seconds", float("nan")),
            ("direct_dns_queries", 1),
            ("remote_unique_names", 0),
            ("server_stop_negative_control", "failed"),
        ]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                validate_feedback({**evidence(), key: value})


if __name__ == "__main__":
    unittest.main()
