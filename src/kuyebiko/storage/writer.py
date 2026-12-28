"""Bounded handoff to one SQLite writer with a dedicated asyncio loop."""

import asyncio
import logging
import time
from datetime import UTC, datetime
from queue import Full, Queue
from threading import Event, Thread

from kuyebiko.storage.incidents import IncidentStore, relevant

log = logging.getLogger(__name__)


class IncidentWriter:
    def __init__(self, store: IncidentStore, capacity: int = 32):
        if capacity < 1:
            raise ValueError("Positive capacity required")
        self.store = store
        self.queue = Queue(capacity)
        self.ready = Event()
        self.loop = None
        self.wake = asyncio.Event()
        self.stopping = Event()
        self.failures = 0
        self.dropped = 0
        self.error = None
        self.last_error = None
        self.thread = Thread(target=self._worker, name="incident-writer")

    def __enter__(self):
        self.thread.start()
        self.ready.wait()
        if self.error:
            self.thread.join()
            raise RuntimeError("Incident storage unavailable") from self.error
        return self

    def __exit__(self, kind, value, tb):
        self.stopping.set()
        self._notify()
        self.thread.join()
        if kind is None and (self.error or self.failures or self.dropped):
            raise RuntimeError(
                f"Storage incomplete: {self.failures} failures, {self.dropped} dropped"
            ) from self.error

    def _notify(self):
        if self.loop is not None:
            try:
                self.loop.call_soon_threadsafe(self.wake.set)
            except RuntimeError:
                # A failed worker may have already closed its loop.
                if not self.loop.is_closed():
                    raise

    def submit(self, result, context):
        if relevant(result):
            try:
                if self.stopping.is_set() or self.error:
                    raise Full
                self.queue.put_nowait((result, context))
                self._notify()
            except Full:
                self.dropped += 1
                log.error("Incident storage gap, dropped %d", self.dropped)

    def _worker(self):
        try:
            asyncio.run(self._run())
        except Exception as exc:
            self.error = exc
            self.last_error = type(exc).__name__
            log.error("Incident writer stopped (%s)", type(exc).__name__)
        finally:
            self.ready.set()

    async def _run(self):
        try:
            await self.store.db.initialize()
            self.loop = asyncio.get_running_loop()
            self.ready.set()
            cleanup = 0
            verify_due = 0
            while not self.stopping.is_set() or not self.queue.empty():
                try:
                    if time.monotonic() >= cleanup:
                        cleanup = time.monotonic() + 3600
                        counts = await self.store.cleanup(datetime.now(UTC))
                        if max(counts.values()) >= 1000:
                            cleanup = time.monotonic() + 1
                    if time.monotonic() >= verify_due:
                        verify_due = time.monotonic() + 60
                        async with self.store.transaction():
                            pass
                    self.wake.clear()
                    if self.queue.empty():
                        if not self.stopping.is_set():
                            delay = max(0, min(cleanup, verify_due) - time.monotonic())
                            try:
                                await asyncio.wait_for(self.wake.wait(), timeout=delay)
                            except TimeoutError:
                                pass
                    else:
                        await self.store.record(*self.queue.get_nowait())
                except Exception as exc:
                    self.failures += 1
                    self.last_error = type(exc).__name__
                    log.error("Storage operation failed (%s)", type(exc).__name__)
        finally:
            await self.store.db.close()
