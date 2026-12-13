"""Tests for the opt-in blocked-requests log file."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
import logging
from pathlib import Path
import stat
import threading
import time
from ipaddress import ip_address
from unittest.mock import PropertyMock, patch

from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import async_capture_events
import pytest

from custom_components.ha_firewall import blocklog
from custom_components.ha_firewall.blocklog import BACKUP_COUNT, BlockLog, format_line
from custom_components.ha_firewall.const import DOMAIN, EVENT_BLOCKED
from custom_components.ha_firewall.hook import install_hook
from custom_components.ha_firewall.runtime import FirewallSettings

from .test_hook import FOREIGN, FakeGeoIP, _enable, _runtime, _setup_http, _xff


def _finish(log: BlockLog) -> None:
    """Stop the writer and wait until it has flushed and exited."""
    thread = log.stop()
    if thread is not None:
        thread.join(5)
        assert not thread.is_alive()
    assert log._thread is None


def _wait(condition: Callable[[], bool]) -> None:
    """Wait (bounded) for something the writer thread does."""
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out waiting for the writer"
        time.sleep(0.005)


def _drained(log: BlockLog) -> bool:
    """True once every queued item has been fully handled by the writer."""
    return log._lines.unfinished_tasks == 0


@contextmanager
def _gated_writer() -> Iterator[threading.Event]:
    """Hold every file write until the yielded event is set (a slow disk)."""
    gate = threading.Event()
    real_emit = blocklog._PrivateRotatingFileHandler.emit

    def emit(self, record):
        assert gate.wait(5)
        real_emit(self, record)

    with patch.object(blocklog._PrivateRotatingFileHandler, "emit", emit):
        try:
            yield gate
        finally:
            gate.set()


async def test_format_line(hass: HomeAssistant) -> None:
    """Local ISO time first, the path last, '-' for unknown values."""
    await hass.config.async_set_time_zone("Europe/Amsterdam")
    now = datetime(2026, 12, 1, 11, 0, 5, 999, tzinfo=UTC)
    assert (
        format_line(now, "country", "direct", FOREIGN, "US", "GET", "/a b")
        == f"2026-12-01T12:00:05+01:00 country direct {FOREIGN} US GET /a b"
    )
    assert format_line(now, "login", "remote_ui", "unknown", None, None, None).endswith(
        " login remote_ui unknown - - -"
    )
    # A space in an earlier field cannot shift the columns.
    assert format_line(now, "country", "direct", "fe80::1%a b", "US", "GET", "/x").endswith(
        " country direct fe80::1%a_b US GET /x"
    )


def test_writes_lines_to_private_file(tmp_path: Path) -> None:
    """Lines are appended by the writer thread to an owner-only file."""
    path = tmp_path / "sub" / "blocked.log"
    log = BlockLog(path)
    log.write("ignored while stopped")
    assert log.active is False
    log.start()
    log.start()  # idempotent
    assert log.active is True
    log.write("one")
    log.write("two")
    _finish(log)
    assert log.active is False
    assert log.stop() is None  # idempotent
    assert path.read_text(encoding="utf-8") == "one\ntwo\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    # A restart appends to the same file.
    log.start()
    log.write("three")
    _finish(log)
    assert path.read_text(encoding="utf-8") == "one\ntwo\nthree\n"


def test_existing_file_is_made_private(tmp_path: Path) -> None:
    """A file that already exists with wider permissions is tightened."""
    path = tmp_path / "blocked.log"
    path.write_text("old\n", encoding="utf-8")
    path.chmod(0o644)
    log = BlockLog(path)
    with patch.object(blocklog, "MAX_BYTES", 12):
        log.start()
        log.write("new line 1")
        log.write("new line 2")
        _finish(log)
    assert {p.name for p in tmp_path.iterdir()} >= {"blocked.log", "blocked.log.1"}
    for file in tmp_path.iterdir():
        assert stat.S_IMODE(file.stat().st_mode) == 0o600, file.name


def test_full_queue_drops_and_reports_without_further_traffic(tmp_path: Path) -> None:
    """A full queue never blocks; the loss is reported even if traffic stops."""
    path = tmp_path / "blocked.log"
    with patch.object(blocklog, "QUEUE_SIZE", 2):
        log = BlockLog(path)
    with _gated_writer() as gate:
        log.start()
        log.write("a")
        _wait(lambda: log._lines.qsize() == 0)  # the writer is stuck on "a"
        for text in ("b", "c", "d", "e"):
            log.write(text)  # b and c fill the queue, d and e are dropped
        assert log._lines.qsize() == 2
        assert log._dropped == 2
        gate.set()
        _wait(lambda: _drained(log) and log._dropped == 0)
        _wait(lambda: path.read_text(encoding="utf-8").count("\n") == 4)
    assert log.active
    _finish(log)
    assert path.read_text(encoding="utf-8").splitlines() == [
        "a",
        "b",
        "c",
        "# 2 blocked requests were not logged (queue full)",
    ]


def test_stop_with_full_queue_does_not_block_and_counts_the_loss(
    tmp_path: Path,
) -> None:
    """stop() makes room for its sentinel; the evicted line is reported."""
    path = tmp_path / "blocked.log"
    with patch.object(blocklog, "QUEUE_SIZE", 2):
        log = BlockLog(path)
    with _gated_writer() as gate:
        log.start()
        log.write("a")
        _wait(lambda: log._lines.qsize() == 0)
        log.write("b")
        log.write("c")
        thread = log.stop()  # must return although the queue is full
        assert thread is not None
        assert thread.is_alive()
        gate.set()
        _finish(log)
    assert path.read_text(encoding="utf-8").splitlines() == [
        "a",
        "c",
        "# 1 blocked requests were not logged (queue full)",
    ]


def test_restart_while_draining_keeps_one_writer(tmp_path: Path) -> None:
    """Off and on again while the disk is slow: same thread, same queue, in order."""
    path = tmp_path / "blocked.log"
    log = BlockLog(path)
    started: list[threading.Thread] = []
    real_start = threading.Thread.start

    def counting_start(self):
        started.append(self)
        real_start(self)

    with (
        _gated_writer() as gate,
        patch.object(threading.Thread, "start", counting_start),
    ):
        log.start()
        lines = log._lines
        log.write("a")
        _wait(lambda: lines.qsize() == 0)
        log.write("b")
        thread = log.stop()
        log.write("not accepted")
        log.start()
        assert log._lines is lines
        assert log._thread is thread
        log.write("c")
        assert log.stop() is thread
        log.start()
        log.write("d")
        gate.set()
        _wait(lambda: _drained(log))
        assert thread.is_alive()  # stale sentinels did not end the writer
        assert log.active
        _finish(log)
    assert len(started) == 1
    assert path.read_text(encoding="utf-8") == "a\nb\nc\nd\n"


def test_thread_start_failure_does_not_raise_and_can_retry(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Logging is optional: a failed thread start is reported, not raised."""
    path = tmp_path / "blocked.log"
    log = BlockLog(path)
    with (
        caplog.at_level(logging.WARNING),
        patch.object(threading.Thread, "start", side_effect=RuntimeError("no threads")),
    ):
        log.start()
    assert log.active is False
    assert log._thread is None
    assert "cannot start the blocked-requests log (RuntimeError)" in caplog.text
    log.write("ignored")
    assert log._lines.qsize() == 0

    log.start()
    assert log.active is True
    log.write("kept")
    _finish(log)
    assert path.read_text(encoding="utf-8") == "kept\n"


def test_rotation_bounds_disk_use(tmp_path: Path) -> None:
    """The file rotates and only BACKUP_COUNT older files are kept."""
    path = tmp_path / "blocked.log"
    log = BlockLog(path)
    with patch.object(blocklog, "MAX_BYTES", 200):
        log.start()
        for i in range(200):
            log.write(f"line {i:04d} " + "x" * 20)
        _finish(log)
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["blocked.log", *(f"blocked.log.{n}" for n in range(1, BACKUP_COUNT + 1))]
    assert all(p.stat().st_size <= 200 for p in tmp_path.iterdir())
    assert path.read_text(encoding="utf-8").splitlines()[-1].startswith("line 0199")


def test_write_error_warns_once_and_recovers(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An unwritable location is reported once; the writer keeps running."""
    blocker = tmp_path / "dir"
    blocker.write_text("a file where the directory should be")
    path = blocker / "blocked.log"
    log = BlockLog(path)
    with caplog.at_level(logging.WARNING):
        log.start()
        thread = log._thread
        assert thread is not None
        log.write("lost 1")
        log.write("lost 2")
        _wait(lambda: _drained(log))  # both attempts have failed and finished
        assert thread.is_alive()
        blocker.unlink()
        log.write("kept")
        _finish(log)
    assert path.read_text(encoding="utf-8") == "kept\n"
    warnings = [r for r in caplog.records if "blocked-requests log" in r.message]
    assert len(warnings) == 1
    assert "lost" not in caplog.text


@pytest.mark.parametrize("enabled", [True, False])
async def test_hook_logs_every_block_only_when_opted_in(
    hass: HomeAssistant, hass_client_no_auth, tmp_path: Path, enabled: bool
) -> None:
    """Opted in: every block gets a line, also those the event throttle drops."""
    await _setup_http(hass)
    path = tmp_path / "blocked.log"
    log = BlockLog(path)
    log.start()
    hass.data[DOMAIN] = _runtime(
        settings=FirewallSettings(frozenset({"NL"}), (), 60),
        log_blocked=enabled,
        block_log=log,
    )
    _enable(hass)
    assert install_hook(hass) is True
    try:
        client = await hass_client_no_auth()
        for _ in range(3):
            resp = await client.get("/api/hafw_test?secret=1", headers=_xff(FOREIGN))
            assert resp.status == 403
        resp = await client.get("/auth/login_flow/x%0b2026%E2%80%A8fake", headers=_xff(FOREIGN))
        assert resp.status == 403
        assert (await client.get("/api/hafw_test", headers=_xff("192.168.1.10"))).status == 200
    finally:
        _finish(log)
    if not enabled:
        assert not path.exists()
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    assert all(line.endswith(f" country direct {FOREIGN} US GET /api/hafw_test") for line in lines[:3])
    # No query string, and control characters cannot forge a line.
    assert lines[3].endswith(f" login direct {FOREIGN} - GET /auth/login_flow/x\\x0b2026\\u2028fake")
    assert "secret" not in "".join(lines)


async def test_scoped_ipv6_address_is_sanitized(
    hass: HomeAssistant, hass_client_no_auth, tmp_path: Path
) -> None:
    """An IPv6 scope id is free text: it is escaped in the file and the event."""
    await _setup_http(hass)
    path = tmp_path / "blocked.log"
    log = BlockLog(path)
    log.start()
    hass.data[DOMAIN] = _runtime(
        settings=FirewallSettings(frozenset({"NL"}), (), 60),
        log_blocked=True,
        geoip=FakeGeoIP({}),
        block_log=log,
    )
    _enable(hass)
    assert install_hook(hass) is True
    events = async_capture_events(hass, EVENT_BLOCKED)
    scoped = "2001:db8::1%a b\u2028" + "x" * 300
    assert str(ip_address(scoped)) == scoped  # Python keeps the scope verbatim
    try:
        client = await hass_client_no_auth()
        with patch(
            "aiohttp.web.BaseRequest.remote",
            new_callable=PropertyMock,
            return_value=scoped,
        ):
            resp = await client.get("/auth/providers")
        assert resp.status == 403
        await hass.async_block_till_done()
    finally:
        _finish(log)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    fields = lines[0].split(" ")
    assert len(fields) == 7
    assert fields[1:3] == ["login", "direct"]
    assert fields[3].startswith("2001:db8::1%a_b\\u2028xxx")
    assert fields[3].endswith("...")
    assert len(fields[3]) <= 67
    assert fields[4:] == ["-", "GET", "/auth/providers"]
    assert len(events) == 1
    assert "\u2028" not in events[0].data["ip"]
    assert len(events[0].data["ip"]) <= 67
