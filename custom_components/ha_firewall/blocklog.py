"""Opt-in log file with one line per blocked request.

The request middleware only formats a line and puts it on a bounded queue; a
writer thread owns the file. Disk use is bounded by rotation and memory by the
queue size, so a flood of blocked requests cannot exhaust either.
"""

from __future__ import annotations

import contextlib
from datetime import datetime
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import threading
from typing import IO

from homeassistant.util import dt as dt_util

_LOGGER = logging.getLogger(__name__)

# About MAX_BYTES * (BACKUP_COUNT + 1) on disk (a file may exceed MAX_BYTES by
# less than one line).
MAX_BYTES = 5 * 1024 * 1024
BACKUP_COUNT = 2
# Lines waiting for the writer thread; further lines are dropped and counted.
QUEUE_SIZE = 10_000
THREAD_NAME = "ha_firewall block log"


def _private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


class _PrivateRotatingFileHandler(RotatingFileHandler):
    """Rotating handler that creates owner-only files and raises on errors."""

    def _open(self) -> IO[str]:
        stream = open(  # noqa: PTH123, SIM115 - mirrors FileHandler._open
            self.baseFilename,
            self.mode,
            encoding=self.encoding,
            errors=self.errors,
            opener=_private_opener,
        )
        # The opener's mode only applies to a new file: tighten an existing
        # one too (rotated files keep the mode of the file they were).
        os.fchmod(stream.fileno(), 0o600)
        return stream

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802
        raise  # noqa: PLE0704 - called from emit()'s except block


def format_line(
    now: datetime,
    rule: str,
    via: str,
    ip: str,
    country: str | None,
    method: str | None,
    path: str | None,
) -> str:
    """Format one log line; the path comes last because it may contain spaces.

    `via` is `remote_ui` (Nabu Casa Remote UI) or `direct`.

    All values must already be sanitized by the caller. Spaces in the fields
    before the path become `_`, so the fields stay in their columns.
    """
    stamp = dt_util.as_local(now).isoformat(timespec="seconds")
    fields = " ".join(
        (value or "-").replace(" ", "_") for value in (rule, via, ip, country, method)
    )
    return f"{stamp} {fields} {path or '-'}"


class BlockLog:
    """Bounded, non-blocking writer for the blocked-requests log file.

    `start`, `stop` and `write` must be called from one thread (the event
    loop). There is one queue for the lifetime of the object and at most one
    writer thread, so the file never has two writers and memory stays bounded
    however often the option is toggled.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lines: queue.Queue[str | None] = queue.Queue(maxsize=QUEUE_SIZE)
        # Guards _accepting, _dropped and _thread between the caller and the
        # writer thread; never held during file I/O.
        self._lock = threading.Lock()
        self._accepting = False
        self._dropped = 0
        self._thread: threading.Thread | None = None

    @property
    def active(self) -> bool:
        """Return True while lines are accepted."""
        return self._accepting

    def start(self) -> None:
        """Accept lines and make sure a writer thread runs.

        Does no file I/O and never raises: logging is optional, so a failure
        to start the thread must not get in the way of the firewall.
        """
        with self._lock:
            if self._accepting:
                return
            if self._thread is not None:
                # Still finishing the previous run; it sees the flag and stays.
                self._accepting = True
                return
            thread = threading.Thread(target=self._run, name=THREAD_NAME, daemon=True)
            try:
                thread.start()
            except RuntimeError as err:
                _LOGGER.warning(
                    "HA Firewall: cannot start the blocked-requests log (%s)",
                    type(err).__name__,
                )
                return
            self._thread = thread
            self._accepting = True

    def stop(self) -> threading.Thread | None:
        """Stop accepting lines; the writer finishes the queue and exits.

        Does not wait. Returns the writer thread (if any) so a caller that may
        block can join it.
        """
        with self._lock:
            if self._accepting:
                self._accepting = False
                while True:
                    try:
                        self._lines.put_nowait(None)
                    except queue.Full:
                        # Make room for the sentinel; the loss is counted.
                        with contextlib.suppress(queue.Empty):
                            if self._lines.get_nowait() is not None:
                                self._dropped += 1
                            self._lines.task_done()
                    else:
                        break
            return self._thread

    def write(self, line: str) -> None:
        """Queue a line; never blocks and never raises."""
        if not self._accepting:
            return
        try:
            self._lines.put_nowait(line)
        except queue.Full:
            with self._lock:
                self._dropped += 1

    def _take_dropped(self) -> int:
        with self._lock:
            dropped, self._dropped = self._dropped, 0
        return dropped

    def _run(self) -> None:
        """Writer thread: the only code that touches the file."""
        lines = self._lines
        handler: _PrivateRotatingFileHandler | None = None
        failed = False

        def close() -> None:
            nonlocal handler
            if handler is not None:
                with contextlib.suppress(Exception):
                    handler.close()
                handler = None

        def emit(line: str) -> None:
            nonlocal handler, failed
            try:
                if handler is None:
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    handler = _PrivateRotatingFileHandler(
                        self.path,
                        maxBytes=MAX_BYTES,
                        backupCount=BACKUP_COUNT,
                        encoding="utf-8",
                    )
                handler.emit(logging.makeLogRecord({"msg": line}))
                failed = False
            except Exception as err:  # noqa: BLE001 - never kill the writer
                if not failed:
                    failed = True
                    _LOGGER.warning(
                        "HA Firewall: cannot write the blocked-requests log (%s)",
                        type(err).__name__,
                    )
                close()

        def report_dropped() -> None:
            if dropped := self._take_dropped():
                emit(f"# {dropped} blocked requests were not logged (queue full)")

        while True:
            line = lines.get()
            if line is not None:
                emit(line)
                lines.task_done()
                if self._dropped and lines.empty():
                    report_dropped()
                continue
            # Sentinel: finish all file work first, then decide under the lock,
            # so a restart can never overlap with this thread's I/O.
            lines.task_done()
            while True:
                report_dropped()
                close()
                with self._lock:
                    if self._accepting or not lines.empty():
                        break  # restarted, or lines queued after a stale sentinel
                    if not self._dropped:
                        self._thread = None
                        return
