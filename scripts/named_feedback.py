"""Bound named-feedback connection churn and validate its release evidence."""
import math
import threading
import time

WARMUP_NAMES = 2304
WORKERS = 8
STARTS_PER_SECOND = 16
MAX_TUNNELS = 4096


class ConnectionPacer:
    """Serialize admissions, with no accumulated burst credit after idle time."""

    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._first = None
        self._last = None
        self.issued = 0

    def admit(self):
        with self._lock:
            if self.issued >= MAX_TUNNELS:
                raise RuntimeError("Named feedback connection budget exhausted")
            now = self._clock()
            if self._last is not None:
                deadline = self._last + 1 / STARTS_PER_SECOND
                while now < deadline:
                    self._sleep(deadline - now)
                    now = self._clock()
            if self._first is None:
                self._first = now
            self._last = now
            self.issued += 1

    @property
    def span_seconds(self):
        if self._first is None:
            return 0.0
        return self._last - self._first


def validate_feedback(report):
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    counts = report["sampled_tunnels_per_worker"]
    require(isinstance(counts, list) and len(counts) == WORKERS
            and all(type(count) is int and count > 0 for count in counts),
            "Missing named feedback worker activity")
    sampled = sum(counts)
    completed = WARMUP_NAMES + sampled
    require(report["warmup_unique_names"] == WARMUP_NAMES
            and report["sampled_named_tunnels"] == sampled
            and report["concurrent_workers"] == WORKERS
            and report["completed_unique_names"] == completed
            and report["admitted_tunnels"] == completed <= MAX_TUNNELS
            and report["connection_budget"] == MAX_TUNNELS
            and report["start_rate_limit_per_second"] == STARTS_PER_SECOND,
            "Invalid named feedback connection budget or counts")
    span = report["admission_span_seconds"]
    require(math.isfinite(span) and span + 1e-6 >= (completed - 1) / STARTS_PER_SECOND,
            "Named feedback admissions were too fast")
    require(report["remote_unique_names"] >= completed
            and report["direct_dns_queries"] == 0
            and report["adaptive_enabled"] is True and report["exploration_configured"] is True
            and report["server_stop_negative_control"] == "passed"
            and report["system_proxy_enabled"] is False,
            "Missing verified named feedback workload")
