# Tripwire Ban Implementation Plan

> **Superseded** by `docs/superpowers/plans/2026-12-11-jail.md` (own jail instead of `ip_bans.yaml`, no banned-request observer). Kept for its history; do not execute.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ban (in Home Assistant's own `ip_bans.yaml`) every non-local, non-trusted client on its first request for a path HA never serves, and keep logging requests that still arrive from banned addresses.

**Architecture:** A pure `rules.is_tripwire_path` plus a new row in `rules.decide`; the firewall middleware bans via HA's `IpBanManager` with an eager task (no I/O in the middleware). A second, observing middleware sits between HA's `forwarded` and `ban` middlewares and records requests from banned addresses through a recording helper shared with the firewall. A fourth switch (`tripwire`, default off) and two Repairs issues complete it.

**Tech Stack:** Python 3.14, Home Assistant 2026.10–2026.11 (`pytest-homeassistant`), aiohttp private middleware internals.

**Spec:** `docs/superpowers/specs/2026-12-01-tripwire-ban-design.md` (read it first; this plan implements it section by section).

## Global Constraints

- Read `AGENTS.md` and `docs/DESIGN.md` before touching `hook.py` or `__init__.py`.
- Run tests exactly as: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q` (add a path/`-k` to narrow).
- The request middlewares perform **no I/O and no executor jobs**. The YAML write happens inside HA's own `IpBanManager.async_add_ban` coroutine, started with `hass.async_create_task(..., eager_start=True)`.
- Never ban: local (`is_local`), trusted networks, unidentified clients (`resolve_client(...) is None`). Do ban: allowed-country, allowlisted-AS and unlocked clients.
- Ban both spellings of an IPv4 address via `unlock._native_forms`.
- Attacker-controlled values (path, method, address strings) go through `rules.sanitize` before logs, events, notifications or entity attributes. Never log the unlock id/path, TOTP code, secret or `User-Agent`.
- `translations/en.json` stays byte-identical to `strings.json`; `nl.json` has the same keys and `{placeholders}`.
- Switch `tripwire` defaults to **off** (also in the provisional runtime).
- No network in tests. Test data fixtures: `tests/fixtures/scan_paths_2026-12-01.txt` (570 scanner paths) and `tests/fixtures/scan_paths_2026-12-01.misses.txt` (the 231 that must not match) — both already exist.
- Commit after every task, on branch `feat/tripwire-ban`, message ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## File map

| File | Change |
|---|---|
| `custom_components/ha_firewall/rules.py` | `Rule.TRIPWIRE`, `Rule.BANNED`, `is_tripwire_path`, `decide`/`check` `tripwire` parameter |
| `custom_components/ha_firewall/runtime.py` | `FirewallRuntime.tripwire` |
| `custom_components/ha_firewall/hook.py` | `_record_block` (extracted), `_ban`, tripwire message, observer middleware, `install_ban_observer`, `ban_observer_ok` |
| `custom_components/ha_firewall/const.py` | `OBSERVER_INSTALLED_KEY`, `ISSUE_TRIPWIRE_BAN`, `ISSUE_BAN_OBSERVER` |
| `custom_components/ha_firewall/__init__.py` | observer install + issue, `update_tripwire_issue`, carry flag over reloads, teardown |
| `custom_components/ha_firewall/switch.py` | `TripwireSwitch` |
| `strings.json`, `translations/en.json`, `translations/nl.json` | switch name, two issues |
| `tests/test_rules.py`, `tests/test_hook.py`, `tests/test_init.py` | tests |
| `scripts/e2e/e2e.py` | tripwire scenario |
| `README.md`, `docs/DESIGN.md`, `AGENTS.md` | docs |

---

### Task 1: `is_tripwire_path` and the new rule names

**Files:**
- Modify: `custom_components/ha_firewall/rules.py` (`Rule` enum near line 33; new function after `is_unlock_path`)
- Test: `tests/test_rules.py`

**Interfaces:**
- Produces: `Rule.TRIPWIRE == "tripwire"`, `Rule.BANNED == "banned"`; `is_tripwire_path(path: str) -> bool`.

- [ ] **Step 1: Write the failing tests** — append to `tests/test_rules.py` (and add `is_tripwire_path` to the import list from `custom_components.ha_firewall.rules`; add `from pathlib import Path` to the imports):

```python
# --- tripwire paths ----------------------------------------------------------

_FIXTURES = Path(__file__).parent / "fixtures"


def _fixture_paths(name: str) -> list[str]:
    lines = (_FIXTURES / name).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def test_rule_names() -> None:
    assert Rule.TRIPWIRE == "tripwire"
    assert Rule.BANNED == "banned"


def test_tripwire_real_scan() -> None:
    """Exactly the listed paths of the 2026-12-01 scan do not trip."""
    paths = _fixture_paths("scan_paths_2026-12-01.txt")
    misses = set(_fixture_paths("scan_paths_2026-12-01.misses.txt"))
    assert len(paths) == 570 and len(misses) == 231
    assert misses <= set(paths)
    assert {p for p in paths if not is_tripwire_path(p)} == misses
    # The scanner's second request already trips.
    assert paths[:2] == ["/", "/.git/HEAD"] and is_tripwire_path(paths[1])


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/",
        "/config",
        "/config/backup",
        "/config/integrations/integration/ha_firewall",
        "/lovelace/0",
        "/history",
        "/logbook",
        "/energy",
        "/todo",
        "/profile/general",
        "/developer-tools/state",
        "/media-browser",
        "/hassio/dashboard",
        "/manifest.json",
        "/service_worker.js",
        "/sw-modern.js",
        "/robots.txt",
        "/.well-known/change-password",
        "/auth/authorize",
        "/auth/login_flow",
        "/auth/token",
        "/api/",
        "/api/.env",
        "/api/hassio_ingress/abc/.git/HEAD",
        "/api/hassio_ingress/abc/index.php",
        "/api/ha_firewall/unlock/abc",
        "/local/foo.php",
        "/local/.env",
        "/hacsfiles/card/.env",
        "/static/icons/x.png",
        "/frontend_latest/app.js",
        "/frontend_es5/app.js",
        "/x.phtml",
        "/x.phpx",
        "/foo/actuator/env",
        "/cvs",
        "/backup.zip",
    ],
)
def test_tripwire_not_real_ha_paths(path: str) -> None:
    assert is_tripwire_path(path) is False


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/.ENV",
        "/API/.env",  # excluded prefixes are case-sensitive, like HA's routes
        "/Api/.git/HEAD",
        "/.env/",
        "/.env;",
        "/a/b/.git/config",
        "/x.PHP",
        "/x.php5",
        "/x.php.bak",
        "/x.php~",
        "/x.php_",
        "/x.php-old",
        "/x.php;.jpg",
        "/wp-login",
        "/blog/wp-admin/",
        "/actuator",
        "/actuator/heapdump",
        "/elmah.AXD",
        "/dump.SQL",
        "/db.sql.gz",
        "/CVS/Entries",
        "/.bash_history",
        "/.DS_Store",
        "/.htpasswd.bak",
        "/_darcs/prefs/binaries",
    ],
)
def test_tripwire_matches(path: str) -> None:
    assert is_tripwire_path(path) is True
```

- [ ] **Step 2: Run to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_rules.py`
Expected: collection error / ImportError for `is_tripwire_path`.

- [ ] **Step 3: Implement** — in `rules.py`, extend `Rule`:

```python
class Rule(StrEnum):
    """Rule that blocked a request."""

    LOGIN = "login"
    COUNTRY = "country"
    TRIPWIRE = "tripwire"
    BANNED = "banned"
```

and add after `is_unlock_path`:

```python
# Prefixes under which Home Assistant itself serves content (API and add-on
# ingress, the www folder, HACS, frontend assets): never a tripwire. Compared
# case-sensitively, like HA's routes, so `/API/.env` still trips.
_TRIPWIRE_EXCLUDED = ("/api/", "/local/", "/hacsfiles/", "/static/", "/frontend_")
_TRIPWIRE_VCS = (".git", ".svn", ".hg", ".bzr")
_TRIPWIRE_DOTFILES = frozenset(
    {
        ".aws",
        ".azure",
        ".ssh",
        ".docker",
        ".dockercfg",
        ".kube",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "_netrc",
        ".ds_store",
        ".my.cnf",
        ".pgpass",
        ".s3cfg",
    }
)
_TRIPWIRE_PHP = re.compile(r"\.php[0-9]?(?:$|[.~_;-])")


def is_tripwire_path(path: str) -> bool:
    """Return True for a path Home Assistant never serves but scanners request.

    Deliberately conservative (a hit bans permanently); see the design spec
    docs/superpowers/specs/2026-12-01-tripwire-ban-design.md §3.
    """
    if path.startswith(_TRIPWIRE_EXCLUDED):
        return False
    segments = [segment.lower() for segment in path.split("/") if segment]
    if not segments:
        return False
    for index, segment in enumerate(segments):
        if (
            segment.startswith(".env")
            or segment.startswith(_TRIPWIRE_VCS)
            or segment == "_darcs"
            or segment in _TRIPWIRE_DOTFILES
            or segment.startswith(".htpasswd")
            or (segment.startswith(".") and segment.endswith("_history"))
            or segment.startswith("wp-")
            or (
                segment == "cvs"
                and segments[index + 1 : index + 2] in (["root"], ["entries"])
            )
        ):
            return True
    last = segments[-1]
    return bool(
        _TRIPWIRE_PHP.search(last)
        or segments[0] == "actuator"
        or last.endswith((".axd", ".sql", ".sql.gz"))
    )
```

- [ ] **Step 4: Run to verify they pass**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_rules.py`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add custom_components/ha_firewall/rules.py tests/test_rules.py tests/fixtures/
git commit -m "Add tripwire path matcher

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: Tripwire row in `decide` and `check`

**Files:**
- Modify: `custom_components/ha_firewall/rules.py` (`decide`, `check`)
- Modify: `docs/DESIGN.md` ("Decision order", lines ~124-135)
- Test: `tests/test_rules.py`

**Interfaces:**
- Consumes: `is_tripwire_path`, `Rule.TRIPWIRE` (Task 1).
- Produces: `decide(..., tripwire: bool = False)` and `check(..., tripwire: bool = False)`. A tripwire hit returns `Decision(False, Rule.TRIPWIRE, country)` where `country` is the upper-cased lookup result or `None`.

- [ ] **Step 1: Write the failing tests** — first extend the `run` helper at the top of `tests/test_rules.py` with a `tripwire=False` keyword and pass it on:

```python
def run(remote, path="/", *, trusted=(), unlocked=(), login_lock=True,
        country_filter=True, countries=None, allowed=frozenset({"NL"}),
        use_lookup=True, tripwire=False):
    consulted = []

    def is_unlocked(ip):
        consulted.append(ip)
        return ip in unlocked

    lookup = None
    if use_lookup:
        lookup = lambda ip: countries.get(str(ip)) if countries else None  # noqa: E731
    d = decide(
        remote=remote, path=path, trusted=list(trusted), is_unlocked=is_unlocked,
        login_lock=login_lock, country_filter=country_filter,
        lookup_country=lookup, allowed_countries=allowed, tripwire=tripwire,
    )
    return d, consulted
```

Then append:

```python
def test_tripwire_off_has_no_effect():
    d, _ = run(PUBLIC_NL, "/.env", countries=C)
    assert d == Decision(True, None, "NL")


def test_tripwire_blocks_allowed_country():
    d, _ = run(PUBLIC_NL, "/.env", countries=C, tripwire=True)
    assert d == Decision(False, Rule.TRIPWIRE, "NL")


def test_tripwire_precedes_country_filter_and_login_lock():
    d, _ = run(PUBLIC_US, "/.git/HEAD", countries=C, tripwire=True)
    assert d == Decision(False, Rule.TRIPWIRE, "US")
    d, _ = run(PUBLIC_US, "/wp-login", countries=C, tripwire=True,
               country_filter=False, login_lock=False)
    assert d.rule is Rule.TRIPWIRE


def test_tripwire_country_without_database():
    d, _ = run(PUBLIC_NL, "/.env", use_lookup=False, tripwire=True)
    assert d == Decision(False, Rule.TRIPWIRE, None)


def test_tripwire_never_local_or_trusted():
    d, _ = run("192.168.1.10", "/.env", tripwire=True)
    assert d.allowed
    d, _ = run(PUBLIC_US, "/.env", countries=C, tripwire=True,
               trusted=parse_networks(["1.1.1.0/24"]))
    assert d.allowed


def test_tripwire_applies_to_unlocked_address():
    d, consulted = run(PUBLIC_US, "/.env", countries=C, tripwire=True,
                       unlocked={ip_address(PUBLIC_US)})
    assert d.rule is Rule.TRIPWIRE
    assert consulted == []  # the tripwire row precedes the grant check


def test_tripwire_unidentified_client_decision():
    d, _ = run(None, "/.env", countries=C, tripwire=True)
    assert d == Decision(False, Rule.TRIPWIRE, None)


def test_tripwire_unlock_path_unaffected():
    d, _ = run(PUBLIC_US, "/api/ha_firewall/unlock/x", countries=C, tripwire=True)
    assert d.allowed


def test_check_passes_tripwire_through():
    result = check(
        remote=PUBLIC_NL, trusted=[], is_unlocked=lambda ip: False,
        login_lock=True, country_filter=True,
        lookup_country=lambda ip: C.get(str(ip)),
        allowed_countries=frozenset({"NL"}), tripwire=True,
    )
    # The dry-run paths are never tripwires.
    assert result.access.allowed
```

- [ ] **Step 2: Run to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_rules.py`
Expected: FAIL with `TypeError: decide() got an unexpected keyword argument 'tripwire'`.

- [ ] **Step 3: Implement** — in `decide`, add the keyword parameter `tripwire: bool = False` (after `allowed_asns`) and insert the row between the unlock-path row and the grant row:

```python
    ip = resolve_client(remote, forwarded_for, trusted)
    if ip is not None and _is_trusted(ip, trusted):
        return Decision(True)
    if is_unlock_path(path):
        return Decision(True)
    if tripwire and is_tripwire_path(path):
        # Before the grant check: an unlocked address is banned too.
        found = (
            lookup_country(ip) if ip is not None and lookup_country is not None else None
        )
        return Decision(False, Rule.TRIPWIRE, found.upper() if found else None)
    if ip is not None and is_unlocked(ip):
        return Decision(True)
```

Update the `decide` docstring's first line to "rows 2-8 of the decision order". In `check`, add `tripwire: bool = False` (after `allowed_asns`) and pass `tripwire=tripwire` in the inner `decide(...)` call.

- [ ] **Step 4: Run to verify they pass**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_rules.py`
Expected: all pass.

- [ ] **Step 5: Update `docs/DESIGN.md` "Decision order"** — replace the numbered list with:

```markdown
1. Supervisor unix socket (HA's `is_supervisor_unix_socket_request`) → allow.
2. Local (HA's `is_local`) or trusted network → allow.
3. Unlock path `/api/ha_firewall/unlock/…` → allow (handled by the unlock view).
4. Tripwire switch on and `rules.is_tripwire_path` → 403, and the client is banned in HA's `ip_bans.yaml` when it is identified (see "Tripwire").
5. IP has an unexpired unlock grant → allow.
6. Login lock on and login path → 403.
7. Country filter on, database loaded, country not allowed or unknown → 403, unless the client is identified and its AS number (ASN database loaded) is on the AS allowlist → allow.
8. Otherwise allow.
```

and add a new section directly after the "Fail-closed AS exemption" paragraph:

```markdown
**Tripwire** (design spec `docs/superpowers/specs/2026-12-01-tripwire-ban-design.md`):
row 4 precedes the grant check on purpose, so an unlocked address that
requests a tripwire path is banned too (owner's decision: shared-NAT risk
accepted). Local and trusted clients never reach row 4; an unidentified client
gets the 403 but is not banned (a spoofable chain must not get an arbitrary
address banned — same reasoning as wrong unlock ids, review #3). The pattern
list is built in and conservative; excluded prefixes (`/api/`, `/local/`,
`/hacsfiles/`, `/static/`, `/frontend_`) are compared case-sensitively.
```

- [ ] **Step 6: Commit**

```bash
git add custom_components/ha_firewall/rules.py tests/test_rules.py docs/DESIGN.md
git commit -m "Add tripwire row to the decision order

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: Ban from the firewall middleware

**Files:**
- Modify: `custom_components/ha_firewall/runtime.py` (`FirewallRuntime`)
- Modify: `custom_components/ha_firewall/hook.py`
- Test: `tests/test_hook.py`

**Interfaces:**
- Consumes: `decide(..., tripwire=...)`, `Rule.TRIPWIRE` (Tasks 1-2); `unlock._native_forms(ip) -> tuple[IPAddress, ...]`.
- Produces: `FirewallRuntime.tripwire: bool = False`; in `hook.py`: `_record_block(hass, rt, request, rule: Rule, ip_str: str, country: str | None) -> None` (records one block; `ip_str` already sanitized, `country` raw) and `_ban(hass, request, client: IPAddress, ip_str: str) -> None`.

- [ ] **Step 1: Write the failing tests** — append to `tests/test_hook.py`. Add imports: `from pathlib import Path`, `from homeassistant.components.http.ban import NOTIFICATION_ID_BAN` (next to `KEY_BAN_MANAGER`), and `from custom_components.ha_firewall import hook`. Constants and tests:

```python
# --- tripwire ------------------------------------------------------------------

NL_CLIENT = "203.0.113.7"  # NL in FakeGeoIP: passes the country filter


async def test_tripwire_bans_allowed_country(
    env, hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """An allowed-country client is banned on its first tripwire request."""
    caplog.set_level(logging.WARNING)
    hass.data[DOMAIN].tripwire = True
    events = async_capture_events(hass, EVENT_BLOCKED)
    with patch.object(hook.persistent_notification, "async_create") as notify:
        resp = await env.get("/.git/HEAD", headers=_xff(NL_CLIENT))
        assert resp.status == 403
        assert "Access denied." in await resp.text()
        # Eager task: the ban is in place before the response was returned.
        lookup = hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup
        assert ip_address(NL_CLIENT) in lookup
        assert ip_address(f"::ffff:{NL_CLIENT}") in lookup
        await hass.async_block_till_done()
    notify.assert_called_once()
    assert notify.call_args.args[3] == NOTIFICATION_ID_BAN
    assert NL_CLIENT in notify.call_args.args[1]
    assert [e.data["rule"] for e in events] == ["tripwire"]
    assert events[0].data["country"] == "NL"
    assert events[0].data["path"] == "/.git/HEAD"
    assert any("banned 203.0.113.7 (tripwire: /.git/HEAD)" in r.message for r in caplog.records)
    assert NL_CLIENT in Path(hass.config.path("ip_bans.yaml")).read_text()

    # From now on HA's own ban middleware refuses every path.
    resp = await env.get("/api/hafw_test", headers=_xff(NL_CLIENT))
    assert resp.status == 403
    assert "message" not in await resp.text()


async def test_tripwire_off_passes(env, hass: HomeAssistant) -> None:
    resp = await env.get("/.env", headers=_xff(NL_CLIENT))
    assert resp.status == 404
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup


async def test_tripwire_local_not_banned(env, hass: HomeAssistant) -> None:
    hass.data[DOMAIN].tripwire = True
    resp = await env.get("/.env", headers=_xff("192.168.1.10"))
    assert resp.status == 404
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup


async def test_tripwire_unidentified_not_banned(env, hass: HomeAssistant) -> None:
    hass.data[DOMAIN].tripwire = True
    resp = await env.get("/.env", headers=_xff(f"{FOREIGN}, 10.0.0.1"))
    assert resp.status == 403
    await hass.async_block_till_done()
    assert not hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup


async def test_tripwire_unlocked_banned(env, hass: HomeAssistant) -> None:
    hass.data[DOMAIN].tripwire = True
    hass.data[UNLOCK_MANAGER_KEY] = SimpleNamespace(
        is_unlocked=lambda ip: str(ip) == FOREIGN
    )
    resp = await env.get("/api/hafw_test", headers=_xff(FOREIGN))
    assert resp.status == 200  # unlocked
    resp = await env.get("/.env", headers=_xff(FOREIGN))
    assert resp.status == 403
    assert ip_address(FOREIGN) in hass.http.app[KEY_BAN_MANAGER].ip_bans_lookup


def test_ban_skips_already_banned(hass: HomeAssistant) -> None:
    """No second task or notification for an address that is already banned."""
    ip = ip_address(NL_CLIENT)
    mgr = SimpleNamespace(ip_bans_lookup={ip: object()})
    request = SimpleNamespace(app={KEY_BAN_MANAGER: mgr}, path="/.env")
    with (
        patch.object(hass, "async_create_task") as create_task,
        patch.object(hook.persistent_notification, "async_create") as notify,
    ):
        hook._ban(hass, request, ip, NL_CLIENT)
    create_task.assert_not_called()
    notify.assert_not_called()


async def test_tripwire_without_ban_manager(
    hass: HomeAssistant, hass_client_no_auth
) -> None:
    """With `ip_ban_enabled: false` the tripwire still answers 403, no ban."""
    assert await async_setup_component(
        hass,
        "http",
        {
            "http": {
                "use_x_forwarded_for": True,
                "trusted_proxies": ["127.0.0.1"],
                "ip_ban_enabled": False,
            }
        },
    )
    await hass.async_block_till_done()
    hass.data[DOMAIN] = _runtime(tripwire=True)
    assert install_hook(hass) is True
    client = await hass_client_no_auth()
    assert KEY_BAN_MANAGER not in hass.http.app
    resp = await client.get("/.env", headers=_xff(NL_CLIENT))
    assert resp.status == 403
```

- [ ] **Step 2: Run to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_hook.py -k "tripwire or ban_skips"`
Expected: FAIL (`FirewallRuntime` has no `tripwire`; `hook._ban` missing).

- [ ] **Step 3: Implement `runtime.py`** — in `FirewallRuntime`, after `log_blocked`:

```python
    # Switch (default off): ban clients that request a tripwire path.
    tripwire: bool = False
```

- [ ] **Step 4: Implement `hook.py`** — imports:

```python
from homeassistant.components import persistent_notification
from homeassistant.components.http.ban import KEY_BAN_MANAGER, NOTIFICATION_ID_BAN

from .rules import IPAddress, Rule, decide, parse_ip, resolve_client, sanitize
from .unlock import UNLOCK_MANAGER_KEY, _native_forms, forwarded_for
```

Add the message (bare on purpose — no hint for the scanner):

```python
MESSAGES = {
    Rule.LOGIN: "Login is only possible from your home network.",
    Rule.COUNTRY: "Access from your location is not allowed.",
    Rule.TRIPWIRE: "Access denied.",
}
```

Extract the recording tail of `firewall_middleware` into a module-level helper (body moved verbatim, only the parameters are new):

```python
def _record_block(
    hass: HomeAssistant,
    rt: FirewallRuntime,
    request: web.Request,
    rule: Rule,
    ip_str: str,
    country: str | None,
) -> None:
    """Record one blocked request: block log line, sensor stats, throttled event/log.

    `ip_str` must already be sanitized; `country` is the raw lookup result.
    No I/O: the block log only queues the line.
    """
    path = sanitize(request.path)
    country = sanitize(country, 8)
    now = dt_util.utcnow()
    stats = rt.stats
    method = sanitize(request.method, 16)
    if rt.log_blocked and (block_log := rt.block_log) is not None:
        # Every block, unthrottled: queued only, a thread does the I/O.
        block_log.write(format_line(now, rule.value, ip_str, country, method, path))
    if stats.record(ip_str, country, rule.value, path or "", now):
        hass.bus.async_fire(
            EVENT_BLOCKED,
            {
                "ip": ip_str,
                "country": country,
                "path": path,
                "method": method,
                "rule": rule.value,
            },
        )
        _LOGGER.warning(
            "Blocked %s request from %s (%s) to %s",
            rule.value,
            ip_str,
            country,
            path,
        )
        if suppressed := stats.take_suppressed():
            _LOGGER.warning(
                "HA Firewall: %d further blocked requests were not logged "
                "individually (rate limit); see the blocked-today sensor",
                suppressed,
            )


def _ban(
    hass: HomeAssistant, request: web.Request, client: IPAddress, ip_str: str
) -> None:
    """Ban a tripwire client in HA's native ban list (both spellings).

    No I/O here: `eager_start` runs `async_add_ban` up to its executor job at
    once, so the address is in `ip_bans_lookup` before the 403 is sent; the
    YAML append then runs inside HA's coroutine.
    """
    mgr = request.app.get(KEY_BAN_MANAGER)
    if mgr is None or client in mgr.ip_bans_lookup:
        return
    for form in _native_forms(client):
        hass.async_create_task(
            mgr.async_add_ban(form), "ha_firewall tripwire ban", eager_start=True
        )
    _LOGGER.warning(
        "HA Firewall: banned %s (tripwire: %s)", ip_str, sanitize(request.path)
    )
    persistent_notification.async_create(
        hass,
        f"HA Firewall tripwire: banned {ip_str}",
        "Banning IP address",
        NOTIFICATION_ID_BAN,
    )
```

Add `from .runtime import FirewallRuntime` under `if TYPE_CHECKING:` (import `TYPE_CHECKING` from `typing`). In `firewall_middleware`, pass `tripwire=rt.tripwire` to `decide(...)`, and replace everything after the `ip_str` computation (from `path = sanitize(request.path)` to the end of the block branch) with:

```python
        _record_block(hass, rt, request, rule, ip_str, decision.country)
        if rule is Rule.TRIPWIRE and client is not None:
            _ban(hass, request, client, ip_str)
        return _block_response(request, rule)
```

- [ ] **Step 5: Run the hook tests**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_hook.py`
Expected: all pass (existing log/event tests prove the extraction kept behaviour).

- [ ] **Step 6: Full suite, then commit**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q`
Expected: all pass.

```bash
git add custom_components/ha_firewall/runtime.py custom_components/ha_firewall/hook.py tests/test_hook.py
git commit -m "Ban tripwire clients through HA's native ban manager

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: Banned-request observer

**Files:**
- Modify: `custom_components/ha_firewall/const.py`
- Modify: `custom_components/ha_firewall/hook.py`
- Modify: `docs/DESIGN.md` ("Request hook")
- Test: `tests/test_hook.py`

**Interfaces:**
- Consumes: `_record_block`, `Rule.BANNED` (Tasks 1, 3).
- Produces: `const.OBSERVER_INSTALLED_KEY = "ha_firewall_observer_installed"`; `hook.install_ban_observer(hass) -> bool` (True when installed or not needed); `hook.ban_observer_ok(hass) -> bool`; middleware function name `banned_observer_middleware`.

- [ ] **Step 1: Write the failing tests** — append to `tests/test_hook.py`; add `OBSERVER_INSTALLED_KEY` to the `const` import and `ban_observer_ok, install_ban_observer` to the `hook` import:

```python
# --- banned-request observer -------------------------------------------------

BANNED_IP = "203.0.113.9"


@pytest.fixture(params=["before", "after"])
async def observed(hass: HomeAssistant, hass_client_no_auth, request):
    """Firewall and observer installed (timing parameterized)."""
    await _setup_http(hass)
    hass.data[DOMAIN] = _runtime()
    if request.param == "before":
        assert hass.http.app.frozen is False
        assert install_hook(hass) is True
        assert install_ban_observer(hass) is True
        client = await hass_client_no_auth()
    else:
        client = await hass_client_no_auth()
        resp = await client.get("/api/hafw_test", headers=_xff(NL_CLIENT))
        assert resp.status == 200  # warms the route cache
        assert hass.http.app.frozen is True
        assert install_hook(hass) is True
        assert install_ban_observer(hass) is True
    return client


def _observer_count(hass: HomeAssistant) -> int:
    app = hass.http.app
    if app.frozen:
        names = [m.__name__ for m, _ in app._middlewares_handlers]
    else:
        names = [m.__name__ for m in app.middlewares]
    return names.count("banned_observer_middleware")


def test_observer_order(observed, hass: HomeAssistant) -> None:
    assert ban_observer_ok(hass) is True
    assert hook_order_ok(hass) is True
    assert _observer_count(hass) == 1


async def test_observer_records_banned(observed, hass: HomeAssistant) -> None:
    events = async_capture_events(hass, EVENT_BLOCKED)
    await hass.http.app[KEY_BAN_MANAGER].async_add_ban(ip_address(BANNED_IP))
    resp = await observed.get("/api/hafw_test", headers=_xff(BANNED_IP))
    assert resp.status == 403
    assert "message" not in await resp.text()  # HA's own 403
    await hass.async_block_till_done()
    assert [e.data["rule"] for e in events] == ["banned"]
    assert events[0].data["ip"] == BANNED_IP
    assert hass.data[DOMAIN].stats.last_rule == "banned"


async def test_observer_ignores_unbanned(observed, hass: HomeAssistant) -> None:
    events = async_capture_events(hass, EVENT_BLOCKED)
    resp = await observed.get("/api/hafw_test", headers=_xff(NL_CLIENT))
    assert resp.status == 200
    await hass.async_block_till_done()
    assert events == []


async def test_tripwire_then_banned_lines(observed, hass: HomeAssistant) -> None:
    rt = hass.data[DOMAIN]
    rt.tripwire = True
    lines: list[str] = []
    rt.block_log = SimpleNamespace(write=lines.append)
    rt.log_blocked = True
    assert (await observed.get("/.git/HEAD", headers=_xff(NL_CLIENT))).status == 403
    assert (await observed.get("/.git/index", headers=_xff(NL_CLIENT))).status == 403
    assert len(lines) == 2
    assert " tripwire 203.0.113.7 NL GET /.git/HEAD" in lines[0]
    assert " banned 203.0.113.7 NL GET /.git/index" in lines[1]


async def test_observer_install_idempotent(observed, hass: HomeAssistant) -> None:
    assert install_ban_observer(hass) is True
    assert _observer_count(hass) == 1


async def test_observer_not_needed_without_ban(hass: HomeAssistant) -> None:
    assert await async_setup_component(
        hass, "http", {"http": {"ip_ban_enabled": False}}
    )
    await hass.async_block_till_done()
    assert install_ban_observer(hass) is True
    assert _observer_count(hass) == 0
    assert ban_observer_ok(hass) is True
    assert OBSERVER_INSTALLED_KEY not in hass.data


async def test_observer_refuses_unexpected_order(hass: HomeAssistant) -> None:
    """forwarded inside ban: not installed, reported, nothing mutated."""
    await _setup_http(hass)
    mws = hass.http.app.middlewares
    forwarded = next(m for m in mws if m.__name__ == "forwarded_middleware")
    mws.remove(forwarded)
    mws.append(forwarded)  # now innermost: inside ban
    before = list(mws)
    assert install_ban_observer(hass) is False
    assert list(mws) == before
    assert ban_observer_ok(hass) is False


async def test_observer_order_check_detects_move(observed, hass: HomeAssistant) -> None:
    app = hass.http.app
    if not app.frozen:
        pytest.skip("frozen chain only")
    handlers = list(app._middlewares_handlers)
    obs = next(h for h in handlers if h[0].__name__ == "banned_observer_middleware")
    handlers.remove(obs)
    app._middlewares_handlers = (*handlers, obs)  # outermost
    web_app._cached_build_middleware.cache_clear()
    assert ban_observer_ok(hass) is False
```

- [ ] **Step 2: Run to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_hook.py -k "observer or banned_lines"`
Expected: ImportError for `install_ban_observer`.

- [ ] **Step 3: Implement `const.py`** — after `HOOK_INSTALLED_KEY`:

```python
OBSERVER_INSTALLED_KEY = "ha_firewall_observer_installed"
```

- [ ] **Step 4: Implement `hook.py`** — imports: `from ipaddress import ip_address`; add `OBSERVER_INSTALLED_KEY` to the `.const` import. Replace the middleware-name constants:

```python
_FORWARDED_MIDDLEWARE = "forwarded_middleware"
_BAN_MIDDLEWARE = "ban_middleware"
_OUTER_MIDDLEWARES = (_FORWARDED_MIDDLEWARE, _BAN_MIDDLEWARE)
_OBSERVER = "banned_observer_middleware"
```

Add:

```python
def _build_observer(hass: HomeAssistant) -> Callable[..., Awaitable[web.StreamResponse]]:
    """Create the middleware that records requests from banned addresses.

    Sits directly outside HA's ban middleware: `request.remote` is already
    the forwarded client, and HA has not refused the request yet. It never
    decides anything — HA's ban middleware produces the 403.
    """

    @web.middleware
    async def banned_observer_middleware(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        rt = hass.data.get(DOMAIN)
        mgr = request.app.get(KEY_BAN_MANAGER)
        if (
            rt is not None
            and mgr is not None
            and mgr.ip_bans_lookup
            and not is_supervisor_unix_socket_request(request)
        ):
            try:
                # The raw form, exactly as HA's ban middleware looks it up.
                banned = ip_address(request.remote) in mgr.ip_bans_lookup  # type: ignore[arg-type]
            except (TypeError, ValueError):
                banned = False
            if banned:
                ip = parse_ip(request.remote)
                geoip = rt.geoip
                country = (
                    geoip.lookup(ip)
                    if ip is not None and geoip is not None and geoip.loaded
                    else None
                )
                _record_block(
                    hass,
                    rt,
                    request,
                    Rule.BANNED,
                    sanitize(ip, 64) or "unknown",
                    country.upper() if country else None,
                )
        return await handler(request)

    return banned_observer_middleware


def install_ban_observer(hass: HomeAssistant) -> bool:
    """Install the banned-request observer once per process.

    Returns True when installed or not needed (HA's IP ban disabled). The
    placement is validated before anything is mutated; on an unexpected
    chain nothing changes and False is returned.
    """
    if hass.data.get(OBSERVER_INSTALLED_KEY):
        return True
    app = hass.http.app
    if KEY_BAN_MANAGER not in app:
        return True
    mw = _build_observer(hass)
    try:
        if not app.frozen:
            # Public list in registration order: outermost first.
            names = [getattr(m, "__name__", "") for m in app.middlewares]
            ban = names.index(_BAN_MIDDLEWARE)
            if names.index(_FORWARDED_MIDDLEWARE) > ban:
                raise ValueError("forwarded middleware runs inside the ban middleware")
            app.middlewares.insert(ban, mw)
        else:
            handlers = getattr(app, "_middlewares_handlers", None)
            cache_clear = getattr(
                web_app._cached_build_middleware,  # noqa: SLF001
                "cache_clear",
                None,
            )
            if not isinstance(handlers, tuple) or not callable(cache_clear):
                raise TypeError("unsupported aiohttp internals")  # noqa: TRY301
            # Tuple order: element 0 is innermost.
            names = [getattr(m, "__name__", "") for m, _ in handlers]
            ban = names.index(_BAN_MIDDLEWARE)
            if names.index(_FORWARDED_MIDDLEWARE) < ban:
                raise ValueError("forwarded middleware runs inside the ban middleware")
            try:
                app._middlewares_handlers = (  # noqa: SLF001
                    *handlers[: ban + 1],
                    (mw, True),
                    *handlers[ban + 1 :],
                )
                cache_clear()
            except Exception:
                app._middlewares_handlers = handlers  # noqa: SLF001
                raise
    except (AttributeError, TypeError, ValueError, RuntimeError) as err:
        _LOGGER.error("HA Firewall: could not install the banned-request observer: %s", err)
        return False
    hass.data[OBSERVER_INSTALLED_KEY] = True
    return True


def ban_observer_ok(hass: HomeAssistant) -> bool:
    """Self-check: the observer sits inside forwarded and outside ban."""
    try:
        names = _effective_order(hass.http.app)
    except (AttributeError, TypeError) as err:
        _LOGGER.error("HA Firewall: cannot verify the middleware order: %s", err)
        return False
    if _BAN_MIDDLEWARE not in names:
        return True
    if _OBSERVER not in names or _FORWARDED_MIDDLEWARE not in names:
        return False
    # Innermost first.
    return (
        names.index(_BAN_MIDDLEWARE)
        < names.index(_OBSERVER)
        < names.index(_FORWARDED_MIDDLEWARE)
    )
```

`names.index` raises `ValueError` when HA's middleware is missing; that is caught and reported.

- [ ] **Step 5: Run the hook tests**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_hook.py`
Expected: all pass.

- [ ] **Step 6: Update `docs/DESIGN.md` "Request hook"** — add after the "Order self-check" bullet:

```markdown
- **Banned-request observer** (`hook.install_ban_observer`): HA's `ban_middleware`
  refuses banned addresses before the firewall runs and logs nothing, so a
  second middleware `banned_observer_middleware` is placed directly outside
  `ban_middleware` (inside `forwarded`). It looks the raw `request.remote` up in
  `ip_bans_lookup` exactly like HA, records hits with rule `banned` through the
  same helper as the firewall (`_record_block`) and always calls the handler;
  HA's ban middleware produces the 403. Frozen app: inserted at
  `index(ban_middleware) + 1` in `_middlewares_handlers` plus `cache_clear()`;
  unfrozen: inserted before `ban_middleware` in the public list. The placement
  is validated before mutating; on an unexpected chain it is not installed and
  `ban_observer_failed` is raised (`hook.ban_observer_ok` re-checks the order).
  Not installed when HA's IP ban is disabled.
```

- [ ] **Step 7: Full suite, then commit**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q`
Expected: all pass.

```bash
git add custom_components/ha_firewall/const.py custom_components/ha_firewall/hook.py tests/test_hook.py docs/DESIGN.md
git commit -m "Log requests from banned addresses

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: Switch, Repairs issues and setup wiring

**Files:**
- Modify: `custom_components/ha_firewall/const.py`
- Modify: `custom_components/ha_firewall/__init__.py` (imports ~line 45-60; `async_setup_entry` ~462-560; `_teardown_shared_state` issue list ~651)
- Modify: `custom_components/ha_firewall/switch.py`
- Modify: `custom_components/ha_firewall/strings.json`, `translations/en.json`, `translations/nl.json`
- Modify: `README.md`, `AGENTS.md`, `docs/DESIGN.md`
- Test: `tests/test_init.py`

**Interfaces:**
- Consumes: `install_ban_observer`, `ban_observer_ok` (Task 4); `FirewallRuntime.tripwire` (Task 3).
- Produces: `const.ISSUE_TRIPWIRE_BAN = "tripwire_ban_unavailable"`, `const.ISSUE_BAN_OBSERVER = "ban_observer_failed"`; `ha_firewall.update_tripwire_issue(hass, runtime) -> None`; entity `switch.ha_firewall_tripwire` (unique id `<entry_id>_tripwire`).

- [ ] **Step 1: Write the failing tests** — in `tests/test_init.py`: add `ISSUE_BAN_OBSERVER, ISSUE_TRIPWIRE_BAN` to the `const` import; add `TRIPWIRE = "switch.ha_firewall_tripwire"` next to `LOG_BLOCKED`; give `_setup_http` and `_setup` an `ip_ban: bool = True` keyword:

```python
async def _setup_http(
    hass: HomeAssistant, threshold: int | None = 5, ip_ban: bool = True
) -> None:
    conf: dict = {"use_x_forwarded_for": True, "trusted_proxies": ["127.0.0.1"]}
    if threshold is not None:
        conf["login_attempts_threshold"] = threshold
    if not ip_ban:
        conf["ip_ban_enabled"] = False
    assert await async_setup_component(hass, "http", {"http": conf})
    assert await async_setup_component(hass, "auth", {})
    await hass.async_block_till_done()
    hass.http.register_view(_TestView)


async def _setup(
    hass: HomeAssistant, *, threshold: int | None = 5, ip_ban: bool = True, **options
) -> MockConfigEntry:
    await _setup_http(hass, threshold, ip_ban)
    entry = _make_entry(**options)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry
```

Then append:

```python
# --- tripwire -----------------------------------------------------------------


async def _switch(hass: HomeAssistant, service: str, entity_id: str = TRIPWIRE) -> None:
    await hass.services.async_call(
        "switch", service, {"entity_id": entity_id}, blocking=True
    )


async def test_tripwire_switch_default_off(hass: HomeAssistant) -> None:
    await _setup(hass)
    rt = hass.data[DOMAIN]
    assert hass.states.get(TRIPWIRE).state == STATE_OFF
    assert rt.tripwire is False
    await _switch(hass, "turn_on")
    assert rt.tripwire is True
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is None  # HA's ban is enabled


async def test_tripwire_switch_restore_on(hass: HomeAssistant) -> None:
    mock_restore_cache(hass, [State(TRIPWIRE, STATE_ON)])
    await _setup(hass)
    assert hass.data[DOMAIN].tripwire is True


async def test_tripwire_switch_admin_only(hass: HomeAssistant) -> None:
    await _setup(hass)
    user_group = await hass.auth.async_get_group(GROUP_ID_USER)
    user = MockUser(groups=[user_group]).add_to_hass(hass)
    with pytest.raises(Unauthorized):
        await hass.services.async_call(
            "switch",
            "turn_on",
            {"entity_id": TRIPWIRE},
            blocking=True,
            context=Context(user_id=user.id),
        )
    assert hass.data[DOMAIN].tripwire is False


async def test_tripwire_issue_without_ip_ban(hass: HomeAssistant) -> None:
    await _setup(hass, ip_ban=False)
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is None
    await _switch(hass, "turn_on")
    issue = _issue(hass, ISSUE_TRIPWIRE_BAN)
    assert issue is not None and issue.severity is ir.IssueSeverity.WARNING
    await _switch(hass, "turn_off")
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is None


async def test_tripwire_issue_restored_on_at_setup(hass: HomeAssistant) -> None:
    mock_restore_cache(hass, [State(TRIPWIRE, STATE_ON)])
    await _setup(hass, ip_ban=False)
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is not None


async def test_tripwire_end_to_end(hass: HomeAssistant, hass_client_no_auth) -> None:
    await _setup(hass)
    _fake_geoip(hass)
    client = await hass_client_no_auth()
    await _switch(hass, "turn_on")
    resp = await client.get("/.env", headers=_xff(FOREIGN_NL))
    assert resp.status == 403
    resp = await client.get("/api/hafw_test", headers=_xff(FOREIGN_NL))
    assert resp.status == 403
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].stats.last_rule == "banned"
    assert _issue(hass, ISSUE_BAN_OBSERVER) is None


async def test_tripwire_flag_survives_reload(hass: HomeAssistant) -> None:
    entry = await _setup(hass)
    await _switch(hass, "turn_on")
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.data[DOMAIN].tripwire is True
    assert hass.states.get(TRIPWIRE).state == STATE_ON


async def test_ban_observer_issue(hass: HomeAssistant) -> None:
    await _setup_http(hass)
    entry = _make_entry()
    entry.add_to_hass(hass)
    with patch(
        "custom_components.ha_firewall.install_ban_observer", return_value=False
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    issue = _issue(hass, ISSUE_BAN_OBSERVER)
    assert issue is not None and issue.severity is ir.IssueSeverity.WARNING
    # The firewall itself still enforces.
    assert hass.states.get(LOGIN_LOCK).state == STATE_ON
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_BAN_OBSERVER) is None


async def test_tripwire_issues_removed_on_teardown(hass: HomeAssistant) -> None:
    entry = await _setup(hass, ip_ban=False)
    await _switch(hass, "turn_on")
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is not None
    assert await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER
    )
    await hass.async_block_till_done()
    assert _issue(hass, ISSUE_TRIPWIRE_BAN) is None
```

Also update `test_setup_runtime_switches_sensor`: add `assert hass.states.get(TRIPWIRE).state == STATE_OFF`.

- [ ] **Step 2: Run to verify they fail**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_init.py -k "tripwire or ban_observer or switches_sensor"`
Expected: FAIL (`switch.ha_firewall_tripwire` does not exist; ImportError for the issue constants).

- [ ] **Step 3: Implement `const.py`** — after `ISSUE_HOSTING_ASN`:

```python
ISSUE_TRIPWIRE_BAN = "tripwire_ban_unavailable"
ISSUE_BAN_OBSERVER = "ban_observer_failed"
```

- [ ] **Step 4: Implement `__init__.py`**
  - Import `ISSUE_BAN_OBSERVER, ISSUE_TRIPWIRE_BAN` from `.const` and change the hook import to `from .hook import ban_observer_ok, hook_order_ok, install_ban_observer, install_hook`.
  - Add, next to `_update_asn_issues`:

```python
@callback
def update_tripwire_issue(hass: HomeAssistant, runtime: FirewallRuntime) -> None:
    """Warn while the tripwire is on but HA's IP ban (the ban store) is off."""
    _set_issue(
        hass,
        ISSUE_TRIPWIRE_BAN,
        runtime.tripwire and KEY_BAN_MANAGER not in hass.http.app,
        ir.IssueSeverity.WARNING,
    )
```

  - In `async_setup_entry`, directly after `hook_installed = install_hook(hass)`:

```python
    observer_installed = install_ban_observer(hass)
```

  - In the publication turn, add `runtime.tripwire = previous.tripwire` after `runtime.log_blocked = previous.log_blocked`.
  - After `_set_issue(hass, ISSUE_HOOK, not hook_ok, ir.IssueSeverity.ERROR)`:

```python
    _set_issue(
        hass,
        ISSUE_BAN_OBSERVER,
        not (observer_installed and ban_observer_ok(hass)),
        ir.IssueSeverity.WARNING,
    )
    update_tripwire_issue(hass, runtime)
```

  - In `_teardown_shared_state`, add `ISSUE_TRIPWIRE_BAN` and `ISSUE_BAN_OBSERVER` to the tuple of issues deleted.

- [ ] **Step 5: Implement `switch.py`** — import: `from . import FirewallConfigEntry, device_info, update_tripwire_issue`. Add the entity to the list in `async_setup_entry`:

```python
            TripwireSwitch(
                entry, runtime, "tripwire", "tripwire", "mdi:alarm-light-outline"
            ),
```

and the class at the end of the file:

```python
class TripwireSwitch(FirewallSwitch):
    """Switch for the tripwire ban (off by default).

    Keeps the Repairs issue in step: the tripwire cannot ban while HA's IP
    ban is disabled.
    """

    def _set(self, value: bool) -> None:
        """Write the flag and update the issue for the active runtime only."""
        super()._set(value)
        if self.hass.data.get(DOMAIN) is self._runtime:
            update_tripwire_issue(self.hass, self._runtime)
```

- [ ] **Step 6: Strings** — in `strings.json` add under `entity.switch` (after `log_blocked`):

```json
      "tripwire": {
        "name": "Tripwire"
      }
```

and under `issues` (after `hosting_asn_allowed`):

```json
    "tripwire_ban_unavailable": {
      "title": "HA Firewall tripwire cannot ban",
      "description": "The tripwire is on, but Home Assistant's IP ban is disabled (`ip_ban_enabled: false`). Requests for tripwire paths are still refused, but the addresses are not banned. Set `ip_ban_enabled: true` under `http:` in configuration.yaml and restart Home Assistant."
    },
    "ban_observer_failed": {
      "title": "HA Firewall cannot log requests from banned addresses",
      "description": "The firewall could not attach its observer next to Home Assistant's ban check. Banned addresses are still refused by Home Assistant, but those requests are not logged or counted. The firewall itself keeps working. Check the logs and report the Home Assistant version."
    }
```

Then `cp custom_components/ha_firewall/strings.json custom_components/ha_firewall/translations/en.json`. In `translations/nl.json` add at the same places:

```json
      "tripwire": {
        "name": "Struikeldraad"
      }
```

```json
    "tripwire_ban_unavailable": {
      "title": "HA Firewall-struikeldraad kan niet bannen",
      "description": "De struikeldraad staat aan, maar de IP-ban van Home Assistant staat uit (`ip_ban_enabled: false`). Verzoeken voor struikeldraadpaden worden nog steeds geweigerd, maar de adressen worden niet gebannen. Zet `ip_ban_enabled: true` onder `http:` in configuration.yaml en herstart Home Assistant."
    },
    "ban_observer_failed": {
      "title": "HA Firewall kan verzoeken van gebannen adressen niet loggen",
      "description": "De firewall kon zijn waarnemer niet naast de ban-controle van Home Assistant plaatsen. Gebannen adressen worden nog steeds door Home Assistant geweigerd, maar die verzoeken worden niet gelogd of geteld. De firewall zelf blijft werken. Controleer de logboeken en meld dit samen met het Home Assistant-versienummer."
    }
```

- [ ] **Step 7: Run the tests**

Run: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q`
Expected: all pass, including `tests/test_translations.py`.

- [ ] **Step 8: Docs**
  - `README.md` "What it does": add after the "Blocked-requests file" bullet:

```markdown
- **Tripwire** — `switch.ha_firewall_tripwire`, **off by default**, administrators only. When on, a request for a path Home Assistant never serves but scanners look for (`/.env`, `/.git/…`, `*.php`, `wp-…`, `/actuator/…`, `*.sql`, credential dotfiles such as `.aws` or `.ssh`) is refused and its address is **banned permanently** in Home Assistant's own `ip_bans.yaml` — also when it comes from an allowed country, an allowlisted AS, or has an active emergency unlock. Local and trusted networks are never banned. Paths under `/api/` (including add-on ingress), `/local/`, `/hacsfiles/`, `/static/` and `/frontend_…` are never tripwires. A ban needs `http: ip_ban_enabled: true` (the default); otherwise a Repairs issue explains that the request is refused but not banned. To lift a ban, remove the address (both the `1.2.3.4` and the `::ffff:1.2.3.4` line) from `ip_bans.yaml` and restart Home Assistant — HA has no unban button.
- **Requests from banned addresses** — Home Assistant refuses them before the firewall runs and logs nothing; HA Firewall still records them (rule `banned`) in the blocked-requests file, the sensor and the rate-limited events/log lines. This covers every ban in `ip_bans.yaml`, including bans for failed logins.
```

    Change the sentence after the list to: "Brute-force protection itself is Home Assistant's built-in `http: ip_ban_enabled` / `login_attempts_threshold`; this integration does not keep its own ban list (failed unlock attempts and tripwire hits feed HA's native ban mechanism)." In the "Blocked-requests file" bullet change "rule (`login` or `country`)" to "rule (`login`, `country`, `tripwire` or `banned`)".
  - `README.md` "Limitations": add:

```markdown
- A tripwire ban is permanent and per address. Everyone behind the same public address (mobile carrier CGNAT, hotel or office Wi-Fi) is banned with it — including you, even with an active emergency unlock; the unlock URL is then refused as well. Requests that were already being processed when the ban landed are evaluated normally. A pass-through reverse proxy (see trust boundary) lets a client name any single address, and thereby get that address banned.
```

  - `docs/DESIGN.md` "Goals and non-goals": change the non-goal bullet to "**No own blocklist / ban manager** — HA's `http: ip_ban_enabled` + `login_attempts_threshold` already does this and sees the real IP via Nabu Casa. The tripwire (decision row 4) feeds HA's ban list instead of keeping its own." Add to "Known limitations and open issues" the same three points as the README limitation (shared NAT, race window, pass-through proxy) plus "Unbanning needs editing `ip_bans.yaml` and a restart (no service)."
  - `AGENTS.md`: in the `hook.py` line, after "the middleware-order self-check (`hook_order_ok`)", add "the banned-request observer (`install_ban_observer`, `ban_observer_ok`) that sits between HA's `forwarded` and `ban` middlewares, and the tripwire ban (`_ban`, via HA's `IpBanManager`)"; in the `rules.py` line add `is_tripwire_path`; change "three switches (login lock, country filter, blocked-requests file)" to "four switches (login lock, country filter, blocked-requests file, tripwire)" in both places it occurs; in the `switch.py` line mention `TripwireSwitch` (updates the `tripwire_ban_unavailable` issue).

- [ ] **Step 9: Commit**

```bash
git add custom_components/ha_firewall tests/test_init.py README.md AGENTS.md docs/DESIGN.md
git commit -m "Add the tripwire switch and its Repairs issues

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: End-to-end check against a real Home Assistant

**Files:**
- Modify: `scripts/e2e/e2e.py` (insert after the "--- switch ---" block, before "--- log hygiene ---")
- Modify: `docs/TESTING.md` (e2e section: list the tripwire scenario)

**Interfaces:**
- Consumes: entity `switch.ha_firewall_tripwire`, `switch.ha_firewall_log_blocked_requests`; `/config/ip_bans.yaml`; `/config/ha_firewall/blocked.log`.

- [ ] **Step 1: Add the scenario**

```python
    # --- tripwire ---
    tw_ip = nl_ip.rsplit(".", 1)[0] + ".77"  # same NL network, not used before
    LOG.append(f"tripwire ip={tw_ip} ({cc(tw_ip)})")
    for entity in ("switch.ha_firewall_tripwire", "switch.ha_firewall_log_blocked_requests"):
        r = host("POST", "/api/services/switch/turn_on", "json", {"entity_id": entity}, bearer=access)
        expect(f"{entity} switched on", r["status"] == 200, r)
    r = client("GET", "/api/", xff=tw_ip, bearer=access)
    expect("tripwire: NL client allowed before", r["status"] == 200, r)
    r = client("GET", "/.env", xff=tw_ip)
    expect("tripwire: /.env refused (403)", r["status"] == 403 and "Access denied" in r["body"], r)
    r = client("GET", "/api/", xff=tw_ip, bearer=access)
    expect("tripwire: NL client banned afterwards", r["status"] == 403, r)
    bans = sh("docker", "exec", "hafw-e2e-ha", "cat", "/config/ip_bans.yaml", check=False)
    expect("tripwire: address in ip_bans.yaml", tw_ip in bans and f"::ffff:{tw_ip}" in bans, "")

    def log_lines():
        out = sh("docker", "exec", "hafw-e2e-ha", "cat", "/config/ha_firewall/blocked.log", check=False)
        return f" tripwire {tw_ip} " in out and f" banned {tw_ip} " in out
    expect("tripwire: blocked.log has tripwire and banned lines", wait_for(log_lines, timeout=20, step=1))
    host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_tripwire"}, bearer=access)
```

Note: `cc(tw_ip)` is only logged; the scenario relies on `tw_ip` being in the same allowed country as `nl_ip`. If it is not NL, the "allowed before" expectation fails and the redacted log shows why — then pick another address from the same `/24` with `cc() == "NL"`.

- [ ] **Step 2: Run the e2e** (needs Docker and network)

Run: `.venv/bin/python scripts/e2e/e2e.py`
Expected: `==== SUMMARY: N/N passed ====`. HA reverts YAML-only `trusted_proxies` after 5 minutes unless the stable config carries them; if the XFF-based checks after the tripwire block start failing with "local" results, that revert is the cause (see `docs/TESTING.md`).

- [ ] **Step 3: Update `docs/TESTING.md`** — add to the e2e scenario list: "tripwire: an allowed-country client requesting `/.env` is refused, lands in `ip_bans.yaml` (both spellings), is refused afterwards, and `blocked.log` holds a `tripwire` and a `banned` line."

- [ ] **Step 4: Commit**

```bash
git add scripts/e2e/e2e.py docs/TESTING.md
git commit -m "Cover the tripwire in the end-to-end test

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```
