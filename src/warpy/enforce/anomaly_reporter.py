"""Retry durable anomaly payloads independently of the protected hot path."""

import logging
import threading
from collections.abc import Callable

import httpx

logger = logging.getLogger(__name__)


class AnomalyReporter:
    """One stoppable reporter owns its client when the caller did not inject one."""

    def __init__(
        self, send: Callable[[httpx.Client], int], interval: float, client: httpx.Client | None,
    ) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, args=(send, interval, client), name="anomaly-reporter", daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()

    def _run(
        self, send: Callable[[httpx.Client], int], interval: float, client: httpx.Client | None,
    ) -> None:
        http = client or httpx.Client(timeout=5.0)
        try:
            backoff = interval
            while not self._stop.is_set():
                try:
                    sent = send(http)
                    backoff = interval
                    if sent:
                        continue
                except Exception as exc:
                    logger.warning("anomaly reporting failed, retrying in %.1fs: %s", backoff, exc)
                    self._stop.wait(backoff)
                    backoff = min(backoff * 2, 30.0)
                    continue
                self._stop.wait(interval)
        finally:
            if client is None:
                http.close()
