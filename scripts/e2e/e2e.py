"""End-to-end check of ha_firewall in a real Home Assistant container
(2026.10.4 by default; override with HAFW_E2E_IMAGE).

See docs/TESTING.md. Run from the repository root with the dev venv:
    .venv/bin/python scripts/e2e/e2e.py [--keep]
Requires the docker CLI with access to a daemon, and network access (HA image,
python:3.14-slim image, DB-IP download from inside the HA container).
"""
import ipaddress, json, os, secrets, shutil, subprocess, sys, time, urllib.request, urllib.error, urllib.parse
import pyotp, maxminddb

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
BASE = os.environ.get("HAFW_E2E_DIR", "/tmp/hafw-e2e")
CFG = f"{BASE}/config"
NET, SUBNET = "hafw-e2e", "10.231.77.0/24"
HA_IP, CL_IP = "10.231.77.10", "10.231.77.20"
IMAGE = os.environ.get("HAFW_E2E_IMAGE", "ghcr.io/home-assistant/home-assistant:2026.10.4")
INNER = f"http://{HA_IP}:8123"
CLIENT_ID = "http://127.0.0.1:18123/"
REDIRECT = "http://127.0.0.1:18123/?auth_callback=1"
LOG = []
RESULTS = []
SECRETS = set()
ABUSE_KEY = os.environ.get("HAFW_E2E_ABUSEIPDB_KEY", "").strip()
if ABUSE_KEY:
    SECRETS.add(ABUSE_KEY)


def red(s: str) -> str:
    for x in SECRETS:
        if x:
            s = s.replace(x, "<redacted>")
    return s


def sh(*args, check=True, stdin=None, env=None):
    # env is merged over the parent environment (the Fernet key is passed this way,
    # never as a docker `-e NAME=value` argument).
    run_env = None if env is None else os.environ | env
    r = subprocess.run(args, capture_output=True, text=True, input=stdin, env=run_env)
    if check and r.returncode:
        # Never include the argument tuple (it can carry tokens) or unredacted stderr.
        raise RuntimeError(f"command failed (exit {r.returncode}): {red(r.stderr)[:500]}")
    return r.stdout


def host(method, path, kind="", body="", bearer="", secret_body=False):
    # "local" requests: from the client container WITHOUT X-Forwarded-For (peer 10.231.77.20 is private => local)
    if kind == "json":
        b = json.dumps(body)
    elif kind == "form":
        b = urllib.parse.urlencode(body)
    else:
        b = ""
    if secret_body:
        out = sh("docker", "exec", "-i", "hafw-e2e-client", "python", "/e2e/client_req.py",
                 method, INNER + path, kind, "-", "", bearer, stdin=b)
    else:
        out = sh("docker", "exec", "hafw-e2e-client", "python", "/e2e/client_req.py",
                 method, INNER + path, kind, b, "", bearer)
    res = json.loads(out)
    LOG.append(red(f"local(10.231.77.20, no XFF) {method} {path} -> {res['status']}"))
    return res


def client(method, path, kind="", body="", xff="", bearer=""):
    if kind == "json":
        body = json.dumps(body)
    elif kind == "form":
        body = urllib.parse.urlencode(body)
    out = sh("docker", "exec", "hafw-e2e-client", "python", "/e2e/client_req.py", method, INNER + path, kind, body, xff, bearer)
    res = json.loads(out)
    LOG.append(red(f"client({CL_IP}, XFF={xff or '-'}) {method} {path} -> {res['status']}"))
    return res


def expect(name, cond, detail=""):
    RESULTS.append((name, bool(cond), red(str(detail))[:300]))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  :: {red(str(detail))[:300]}"), flush=True)


def wait_for(fn, timeout=300, step=3):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(step)
    return False


def cleanup():
    sh("docker", "rm", "-f", "hafw-e2e-ha", "hafw-e2e-client", "hafw-e2e-snitun", check=False)
    sh("docker", "network", "rm", NET, check=False)
    sh("docker", "network", "rm", "hafw-e2e-door", check=False)


def _finish():
    print("\n==== REQUEST LOG (redacted) ====")
    print("\n".join(LOG))
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n==== SUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed ====")
    for n in failed:
        print("FAILED:", n)
    return 1 if failed else 0


def frontdoor_stage(nl_ip, jail_ip, fernet, access):
    """Real FrontDoorPolicy through snitun, after the direct-path jail stage."""
    sh("docker", "cp", os.path.join(HERE, "frontdoor", "tls_client.py"), "hafw-e2e-client:/e2e/tls_client.py")

    def tls_call(src):
        out = sh("docker", "exec", "hafw-e2e-client", "python", "/e2e/tls_client.py",
                 "10.231.78.30", "8443", src, "hafw-proto.local", "/api/hafw_proto/whoami")
        try:
            res = json.loads(out)
        except json.JSONDecodeError:
            res = {"tls": False, "status": None, "body": "", "error": "JSONDecodeError"}
        LOG.append(red(f"tls({src}) -> tls={res.get('tls')} status={res.get('status')} error={res.get('error')}"))
        return res

    def proto_stats(probe_ip=""):
        path = "/api/hafw_proto/stats" + (f"?probe={probe_ip}" if probe_ip else "")
        res = host("GET", path)
        return json.loads(res["body"]) if res["status"] == 200 else {}

    def seen_remote(result):
        if not result.get("body"):
            return {}
        try:
            return json.loads(result["body"])
        except json.JSONDecodeError:
            return {}

    # Fernet stays off the docker exec argument list (secret_body).
    r = host("POST", "/api/hafw_proto/setup", "json",
             {"server": "10.231.78.30", "port": 8443, "fernet": fernet,
              "mode": "real", "denied": jail_ip},
             secret_body=True)
    body = json.loads(r["body"]) if r["status"] == 200 else {}
    expect("front door setup connected", r["status"] == 200 and body.get("ok") is True, body)
    stats = proto_stats()
    expect("front door off installs nothing", stats.get("policy") == "NoneType", stats)

    r = host("POST", "/api/services/switch/turn_on", "json",
             {"entity_id": "switch.ha_firewall_front_door"}, bearer=access)
    expect("front door switched on", r["status"] == 200, r)
    stats = proto_stats()
    expect("front door on installs FrontDoorPolicy", stats.get("policy") == "FrontDoorPolicy", stats)

    allowed = tls_call(nl_ip)
    seen = seen_remote(allowed)
    expect("front door: allowed NL reaches HA as the PROXY address",
           allowed.get("tls") is True and allowed.get("status") == 200 and seen.get("remote") == nl_ip, allowed)

    r = host("POST", "/api/services/switch/turn_on", "json",
             {"entity_id": "switch.ha_firewall_tripwire"}, bearer=access)
    expect("front door: tripwire on for a fresh address", r["status"] == 200, r)
    r = client("GET", "/.env", xff=jail_ip)
    expect("front door: first tripwire hit on the fresh address", r["status"] == 403, r)
    r = client("GET", "/.git/HEAD", xff=jail_ip)
    expect("front door: second tripwire hit on the fresh address", r["status"] == 403, r)
    f0 = proto_stats().get("factory_calls")
    denied = tls_call(jail_ip)
    expect("front door: jailed address never completes TLS",
           denied.get("tls") is False and denied.get("status") is None, denied)
    expect("front door: jailed address did not call the protocol factory",
           proto_stats().get("factory_calls") == f0, f0)
    time.sleep(11)
    st = json.loads(host("GET", "/api/states/sensor.ha_firewall_blocked_today", bearer=access)["body"])
    expect("front door: blocked by rule door:jailed",
           st.get("attributes", {}).get("last_rule") == "door:jailed", st.get("attributes"))
    logtxt = subprocess.run(["docker", "logs", "hafw-e2e-ha"], capture_output=True, text=True)
    full = logtxt.stdout + logtxt.stderr
    expect("front door: snitun warning for the jailed address is suppressed",
           f"Block request from {jail_ip}" not in full, "")

    latency = proto_stats(nl_ip).get("latency_us")
    LOG.append(f"front door latency_us={latency}")
    expect("front door check_policy mean latency_us < 500",
           type(latency) in (int, float) and latency < 500, latency)

    before_id = proto_stats().get("connector_id")
    r = host("POST", "/api/hafw_proto/recreate", "json", {})
    info = json.loads(r["body"]) if r["status"] == 200 else {}
    expect("front door recreate installs a new connector",
           r["status"] == 200 and info.get("ok") is True and info.get("connector_id") != before_id, info)
    stats = proto_stats()
    expect("front door reinstalled after backend re-creation", stats.get("policy") == "FrontDoorPolicy", stats)
    still = tls_call(jail_ip)
    expect("front door: jailed address still closed after recreate", still.get("tls") is False, still)
    again = tls_call(nl_ip)
    seen = seen_remote(again)
    expect("front door: NL still allowed after recreate",
           again.get("tls") is True and again.get("status") == 200 and seen.get("remote") == nl_ip, again)

    r = host("POST", "/api/services/switch/turn_off", "json",
             {"entity_id": "switch.ha_firewall_front_door"}, bearer=access)
    expect("front door switched off", r["status"] == 200, r)
    opened = tls_call(jail_ip)
    expect("front door off: jailed address reaches TLS and the HTTP jail",
           opened.get("tls") is True and opened.get("status") == 403, opened)

    r = host("POST", "/api/services/ha_firewall/jail_release", "json", {"ip": jail_ip}, bearer=access)
    expect("front door: jail_release of the snitun probe", r["status"] == 200, r)
    r = host("POST", "/api/services/switch/turn_off", "json",
             {"entity_id": "switch.ha_firewall_tripwire"}, bearer=access)
    expect("front door: tripwire switched off", r["status"] == 200, r)


def frontdoor_gate(nl_ip, us_ip, fernet):
    """Spec §4 prototype: real snitun, plain AccessList, no ha_firewall policy."""
    versions = sh(
        "docker", "exec", "hafw-e2e-ha", "python3", "-c",
        "import importlib.metadata as m; print(m.version('snitun'), m.version('hass-nabucasa'))",
    ).strip()
    print(versions, flush=True)
    LOG.append(f"image snitun hass-nabucasa: {versions}")
    probe = (
        "import inspect\n"
        "try:\n"
        "    from snitun.client.access_list import AccessListAction\n"
        "    from snitun.server.run import SniTunServerSingle\n"
        "except Exception as err:\n"
        "    print('MISSING', type(err).__name__)\n"
        "else:\n"
        "    has = 'proxy_protocol' in inspect.signature(SniTunServerSingle).parameters\n"
        "    print('OK' if has else 'MISSING proxy_protocol', AccessListAction.__name__)\n"
    )
    probed = sh("docker", "exec", "hafw-e2e-ha", "python3", "-c", probe).strip()
    expect("image has AccessListAction and SniTunServerSingle.proxy_protocol", probed.startswith("OK"), probed)

    sh("docker", "cp", os.path.join(HERE, "frontdoor", "tls_client.py"), "hafw-e2e-client:/e2e/tls_client.py")
    ready = wait_for(lambda: host("GET", "/api/hafw_proto/whoami")["status"] == 200, timeout=60)
    expect("hafw_proto whoami is served", ready)

    # secret_body keeps the Fernet key off the docker exec argument list.
    r = host("POST", "/api/hafw_proto/setup", "json",
             {"server": "10.231.78.30", "port": 8443, "fernet": fernet, "mode": "gate", "denied": us_ip},
             secret_body=True)
    body = json.loads(r["body"]) if r["status"] == 200 else {}
    expect("prototype setup connected", r["status"] == 200 and body.get("ok") is True, body)

    def tls_call(src):
        out = sh("docker", "exec", "hafw-e2e-client", "python", "/e2e/tls_client.py",
                 "10.231.78.30", "8443", src, "hafw-proto.local", "/api/hafw_proto/whoami")
        try:
            res = json.loads(out)
        except json.JSONDecodeError:
            res = {"tls": False, "status": None, "body": "", "error": "JSONDecodeError"}
        LOG.append(red(f"tls({src}) -> tls={res.get('tls')} status={res.get('status')} error={res.get('error')}"))
        return res

    def proto_stats(probe_ip=""):
        path = "/api/hafw_proto/stats" + (f"?probe={probe_ip}" if probe_ip else "")
        res = host("GET", path)
        return json.loads(res["body"]) if res["status"] == 200 else {}

    def allow_and_deny(label):
        allowed = tls_call(nl_ip)
        seen = {}
        if allowed.get("body"):
            try:
                seen = json.loads(allowed["body"])
            except json.JSONDecodeError:
                seen = {}
        expect(f"{label}: allowed reaches HA as the PROXY address",
               allowed.get("tls") is True and allowed.get("status") == 200 and seen.get("remote") == nl_ip, allowed)
        expect(f"{label}: X-Forwarded-For is ignored for the cloud request",
               seen.get("xff") == "1.2.3.4" and seen.get("remote") != "1.2.3.4", seen)
        f0 = proto_stats().get("factory_calls")
        denied = tls_call(us_ip)
        expect(f"{label}: denied connection never completes TLS",
               denied.get("tls") is False and denied.get("status") is None, denied)
        expect(f"{label}: denied connection did not call the protocol factory",
               proto_stats().get("factory_calls") == f0, f0)

    allow_and_deny("gate")
    latency = proto_stats(nl_ip).get("latency_us")
    LOG.append(f"latency_us={latency}")
    expect("check_policy mean latency_us < 500", type(latency) in (int, float) and latency < 500, latency)
    before_id = proto_stats().get("connector_id")
    r = host("POST", "/api/hafw_proto/recreate", "json", {})
    info = json.loads(r["body"]) if r["status"] == 200 else {}
    expect("recreate installs a new connector",
           r["status"] == 200 and info.get("ok") is True and info.get("connector_id") != before_id, info)
    allow_and_deny("after recreate")

    logtxt = subprocess.run(["docker", "logs", "hafw-e2e-ha"], capture_output=True, text=True)
    full = logtxt.stdout + logtxt.stderr
    expect("HA log contains no Fernet key", fernet not in full, "")
    blocks = full.count("Block request from")
    LOG.append(f"Block request from count={blocks}")
    expect("HA log shows snitun blocked the denied address", f"Block request from {us_ip}" in full, blocks)


def main():
    frontdoor = "--frontdoor-proto" in sys.argv
    cleanup()
    if os.path.exists(CFG):
        shutil.rmtree(CFG)
    os.makedirs(CFG + "/custom_components")
    shutil.copytree(f"{REPO}/custom_components/ha_firewall", f"{CFG}/custom_components/ha_firewall",
                    ignore=shutil.ignore_patterns("__pycache__"))
    yaml = ("default_config:\n\nhttp:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 10.231.77.20\n"
            "  ip_ban_enabled: true\n  login_attempts_threshold: 5\n\nlogger:\n  default: warning\n")
    shutil.copytree(os.path.join(HERE, "frontdoor", "hafw_proto"), f"{CFG}/custom_components/hafw_proto",
                    ignore=shutil.ignore_patterns("__pycache__"))
    yaml += "\nhafw_proto:\n"
    with open(CFG + "/configuration.yaml", "w") as f:
        f.write(yaml)
    sh("docker", "network", "create", "--subnet", SUBNET, NET)
    sh("docker", "create", "--name", "hafw-e2e-ha", "--network", NET, "--ip", HA_IP,
       "-e", "TZ=Europe/Amsterdam", IMAGE)
    sh("docker", "cp", CFG + "/.", "hafw-e2e-ha:/config/")
    from cryptography.fernet import Fernet
    fernet = Fernet.generate_key().decode()
    SECRETS.add(fernet)
    sh("docker", "network", "create", "--internal", "--subnet", "10.231.78.0/24", "hafw-e2e-door")
    # HA joins the internal network before it is started.
    sh("docker", "network", "connect", "--ip", "10.231.78.10", "hafw-e2e-door", "hafw-e2e-ha")
    sh("docker", "create", "--name", "hafw-e2e-snitun", "--network", "hafw-e2e-door", "--ip", "10.231.78.30",
       "--entrypoint", "python3", "-e", "HAFW_PROTO_FERNET", IMAGE, "/proto/snitun_server.py",
       env={"HAFW_PROTO_FERNET": fernet})
    # Copy into the created container before it starts; copying the directory creates /proto.
    sh("docker", "cp", os.path.join(HERE, "frontdoor") + "/.", "hafw-e2e-snitun:/proto")
    sh("docker", "start", "hafw-e2e-snitun")
    sh("docker", "start", "hafw-e2e-ha")
    sh("docker", "run", "-d", "--name", "hafw-e2e-client", "--network", NET, "--ip", CL_IP,
       "python:3.14-slim", "sleep", "infinity")
    sh("docker", "network", "connect", "--ip", "10.231.78.20", "hafw-e2e-door", "hafw-e2e-client")
    sh("docker", "exec", "hafw-e2e-client", "mkdir", "-p", "/e2e")
    sh("docker", "cp", os.path.join(HERE, "client_req.py"), "hafw-e2e-client:/e2e/client_req.py")
    ok = wait_for(lambda: host("GET", "/api/onboarding")["status"] == 200, timeout=420)
    expect("HA started and onboarding endpoint reachable", ok)

    # --- onboarding from host (local, peer = docker gateway) ---
    pw = secrets.token_urlsafe(16); SECRETS.add(pw)
    r = host("POST", "/api/onboarding/users", "json",
             {"client_id": CLIENT_ID, "name": "E2E", "username": "e2e", "password": pw, "language": "en"})
    expect("onboarding user created", r["status"] == 200, r)
    code = json.loads(r["body"])["auth_code"]; SECRETS.add(code)
    r = host("POST", "/auth/token", "form", {"grant_type": "authorization_code", "code": code, "client_id": CLIENT_ID})
    expect("authorization_code grant (local)", r["status"] == 200, r)
    tok = json.loads(r["body"]); access, refresh = tok["access_token"], tok["refresh_token"]
    SECRETS.update({access, refresh})
    for step, body in (("core_config", {}), ("analytics", {}), ("integration", {"client_id": CLIENT_ID, "redirect_uri": REDIRECT})):
        r = host("POST", f"/api/onboarding/{step}", "json", body, bearer=access)
        expect(f"onboarding step {step}", r["status"] == 200, r)

    # --- add integration via config flow ---
    r = host("POST", "/api/config/config_entries/flow", "json", {"handler": "ha_firewall"}, bearer=access)
    expect("config flow started (user step)", r["status"] == 200 and json.loads(r["body"]).get("step_id") == "user", r)
    flow_id = json.loads(r["body"])["flow_id"]
    r = host("POST", f"/api/config/config_entries/flow/{flow_id}", "json",
             {"allowed_countries": ["NL"], "trusted_networks": [], "unlock_minutes": 60}, bearer=access)
    j = json.loads(r["body"])
    expect("totp step shown with placeholders", j.get("step_id") == "totp" and "secret" in j.get("description_placeholders", {}), j.get("step_id"))
    ph = j["description_placeholders"]; secret = ph["secret"]; unlock_path = ph["unlock_path"]
    SECRETS.update({secret, unlock_path.rsplit("/", 1)[-1]})
    expect("qr code rendered as svg", "<svg" in ph.get("qr_code", ""), "")
    totp = pyotp.TOTP(secret)
    r = host("POST", f"/api/config/config_entries/flow/{flow_id}", "json", {"code": "000000" if totp.now() != "000000" else "111111"}, bearer=access)
    expect("wrong enrollment code rejected", json.loads(r["body"]).get("errors", {}).get("base") == "invalid_code" or "invalid_code" in r["body"], r["body"][:200])
    enroll_step = int(time.time() // 30)
    r = host("POST", f"/api/config/config_entries/flow/{flow_id}", "json", {"code": totp.now()}, bearer=access)
    expect("config entry created", json.loads(r["body"]).get("type") == "create_entry", r["body"][:300])

    def fetch_db():
        r = subprocess.run(["docker", "exec", "hafw-e2e-ha", "cat", "/config/ha_firewall/meta.json"], capture_output=True, text=True)
        if r.returncode:
            return False
        os.makedirs(f"{CFG}/ha_firewall", exist_ok=True)
        open(f"{CFG}/ha_firewall/meta.json", "w").write(r.stdout)
        sh("docker", "cp", "hafw-e2e-ha:/config/ha_firewall/dbip-country-lite.mmdb", f"{CFG}/ha_firewall/dbip-country-lite.mmdb")
        return True
    ok = wait_for(fetch_db, timeout=300)
    expect("GeoIP DB downloaded from DB-IP (meta.json present)", ok)
    meta = json.load(open(f"{CFG}/ha_firewall/meta.json")) if ok else {}
    size = os.path.getsize(f"{CFG}/ha_firewall/dbip-country-lite.mmdb") if ok else 0
    LOG.append(f"geoip meta={meta} size={size}")
    rdr = maxminddb.open_database(f"{CFG}/ha_firewall/dbip-country-lite.mmdb")
    def cc(ip):
        rec = rdr.get(ip); return (rec or {}).get("country", {}).get("iso_code")
    nl_candidates = ("145.97.0.1", "145.100.0.1", "94.198.159.1", "185.15.58.1", "82.94.0.1")
    nl_ip = next(ip for ip in nl_candidates if cc(ip) == "NL")
    us_ip, us_ip2, us_ip3 = "8.8.8.8", "8.8.4.4", "4.2.2.2"
    # A second NL address so the door jail is not the address used for the allow check.
    # A US address still jails: the tripwire row is before the country filter.
    jail_ip = next((ip for ip in nl_candidates if ip != nl_ip and cc(ip) == "NL"), us_ip2)
    LOG.append(f"nl_ip={nl_ip} ({cc(nl_ip)}), us_ip={us_ip} ({cc(us_ip)}), us_ip2={us_ip2} ({cc(us_ip2)}), us_ip3={us_ip3} ({cc(us_ip3)}), jail_ip={jail_ip} ({cc(jail_ip)})")
    ok = wait_for(lambda: host("GET", "/api/states/sensor.ha_firewall_blocked_today", bearer=access)["status"] == 200, timeout=60)
    expect("blocked_today sensor exists", ok)

    if frontdoor:
        frontdoor_gate(nl_ip, us_ip, fernet)
        return _finish()

    LOGIN_FLOW = {"client_id": CLIENT_ID, "handler": ["homeassistant", None], "redirect_uri": REDIRECT}

    # --- NL foreign (allowed country, not local) ---
    r = client("POST", "/auth/token", "form", {"grant_type": "refresh_token", "refresh_token": refresh, "client_id": CLIENT_ID}, xff=nl_ip)
    expect("NL: refresh_token grant succeeds (Companion keeps working)", r["status"] == 200 and "access_token" in r["body"], r)
    nl_access = json.loads(r["body"]).get("access_token", ""); SECRETS.add(nl_access)
    r = client("GET", "/api/", xff=nl_ip, bearer=nl_access)
    expect("NL: authenticated API call works", r["status"] == 200 and "API running" in r["body"], r)
    r = client("POST", "/auth/login_flow", "json", LOGIN_FLOW, xff=nl_ip)
    expect("NL: login flow blocked (403 JSON)", r["status"] == 403 and "home network" in r["body"] and "json" in (r["ctype"] or ""), r)
    r = client("GET", "/auth/authorize", xff=nl_ip)
    expect("NL: /auth/authorize blocked (403 HTML)", r["status"] == 403 and "Access denied" in r["body"] and "html" in (r["ctype"] or ""), r)
    expect("block body does not contain the IP", nl_ip not in r["body"], "")

    # --- US foreign ---
    r = client("GET", "/api/", xff=us_ip, bearer=access)
    expect("US: API blocked by country filter (403)", r["status"] == 403 and "location" in r["body"], r)
    r = client("GET", "/", xff=us_ip)
    expect("US: frontend blocked (403 HTML)", r["status"] == 403 and "html" in (r["ctype"] or ""), r)

    # --- local client (no XFF; peer 10.231.77.20 private) ---
    r = client("POST", "/auth/login_flow", "json", LOGIN_FLOW)
    expect("local: login flow allowed (form)", r["status"] == 200 and '"form"' in r["body"], r)

    time.sleep(12)
    r = host("GET", "/api/states/sensor.ha_firewall_blocked_today", bearer=access)
    st = json.loads(r["body"]) if r["status"] == 200 else {}
    expect("blocked_today counts blocks", r["status"] == 200 and int(float(st.get("state", 0))) >= 3, st.get("state"))

    # --- unlock ---
    wait_for(lambda: int(time.time() // 30) > enroll_step, timeout=40, step=1)
    r = client("GET", unlock_path, xff=us_ip)
    expect("unlock form served to US IP", r["status"] == 200 and "<form" in r["body"], r["status"])
    c = totp.now()
    r = client("POST", unlock_path, "form", {"code": c}, xff=us_ip)
    expect("valid TOTP unlocks US IP", r["status"] == 200 and "Unlocked until" in r["body"], r)
    r = client("GET", "/api/", xff=us_ip, bearer=access)
    expect("US (unlocked): API allowed", r["status"] == 200, r)
    r = client("POST", "/auth/login_flow", "json", LOGIN_FLOW, xff=us_ip)
    expect("US (unlocked): login flow allowed (form)", r["status"] == 200 and '"form"' in r["body"], r)
    r = client("POST", unlock_path, "form", {"code": c}, xff=us_ip)
    expect("replayed TOTP code rejected (403)", r["status"] == 403, r)
    r = client("GET", "/api/ha_firewall/unlock/wrongid", xff=us_ip3)
    expect("wrong unlock id -> 404", r["status"] == 404, r)

    # --- switch ---
    r = host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_country_filter"}, bearer=access)
    expect("country filter switched off", r["status"] == 200, r)
    r = client("GET", "/api/", xff=us_ip2, bearer=access)
    expect("US2 with country filter off: allowed", r["status"] == 200, r)
    r = client("POST", "/auth/login_flow", "json", LOGIN_FLOW, xff=us_ip2)
    expect("US2 with country filter off: login lock still blocks", r["status"] == 403, r)
    host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_country_filter"}, bearer=access)
    r = client("GET", "/api/", xff=us_ip2, bearer=access)
    expect("US2 with country filter on again: blocked", r["status"] == 403, r)

    # --- callback exemption and the block-log `via` column (us_ip2: US, not unlocked) ---
    hook_id = "hafw-e2e-" + secrets.token_hex(8)
    r = host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_log_blocked_requests"}, bearer=access)
    expect("blocked-requests file switched on", r["status"] == 200, r)
    r = client("POST", f"/api/webhook/{hook_id}", "json", {}, xff=us_ip2)
    expect("US2: webhook callback passes the country filter (exemption on)", r["status"] == 200, r)
    r = client("POST", f"/api/webhook/{hook_id}%2Fx", "json", {}, xff=us_ip2)
    expect("US2: webhook with encoded '/' gets no exemption (403)", r["status"] == 403 and "location" in r["body"], r)
    r = client("POST", "/auth/login_flow", "json", LOGIN_FLOW, xff=us_ip2)
    expect("US2: exemption leaves the login lock alone (403)", r["status"] == 403, r)
    r = host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_callbacks_bypass_country_filter"}, bearer=access)
    expect("callback exemption switched off", r["status"] == 200, r)
    r = client("POST", f"/api/webhook/{hook_id}", "json", {}, xff=us_ip2)
    expect("US2: webhook blocked by country with the exemption off (403)", r["status"] == 403, r)
    host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_callbacks_bypass_country_filter"}, bearer=access)
    want = f" country direct {us_ip2} US POST /api/webhook/{hook_id}"

    def block_log_lines():
        return sh("docker", "exec", "hafw-e2e-ha", "cat", "/config/ha_firewall/blocked.log", check=False).splitlines()

    ok = wait_for(lambda: any(line.endswith(want) for line in block_log_lines()), timeout=20, step=1)
    lines = block_log_lines()
    expect("block log: country block with via column `direct`", ok, red("\n".join(lines[-5:])))
    # Two plain webhook calls were made (exempted, then with the exemption off): one line.
    expect("block log: the exempted webhook call left no line",
           sum(line.endswith(want) for line in lines) == 1, red("\n".join(lines[-5:])))
    host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_log_blocked_requests"}, bearer=access)

    # --- tripwire and jail (nl_ip: global, allowed country) ---
    r = host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_tripwire"}, bearer=access)
    expect("tripwire switched on", r["status"] == 200, r)
    r = client("GET", "/.env", xff=nl_ip)
    expect("NL: first tripwire hit -> 403", r["status"] == 403 and "Access denied" in r["body"], r)
    r = client("GET", "/api/", xff=nl_ip, bearer=nl_access)
    expect("NL after one hit: still allowed (corroboration)", r["status"] == 200, r)
    r = client("GET", "/.git/HEAD", xff=nl_ip)
    expect("NL: second tripwire hit -> 403", r["status"] == 403, r)
    r = client("GET", "/api/", xff=nl_ip, bearer=nl_access)
    expect("NL jailed: API blocked (403 JSON, generic message)", r["status"] == 403 and "Access denied." in r["body"] and nl_ip not in r["body"], r)
    r = host("POST", "/api/services/ha_firewall/jail_list?return_response", "json", {}, bearer=access)
    listed = json.loads(r["body"]).get("service_response", {}).get("entries", []) if r["status"] == 200 else []
    expect("jail_list returns the NL address with category vcs", any(e.get("address") == nl_ip and e.get("category") == "vcs" for e in listed), r)
    r = host("POST", "/api/services/ha_firewall/jail_release", "json", {"ip": nl_ip}, bearer=access)
    expect("jail_release accepted", r["status"] == 200, r)
    r = client("GET", "/api/", xff=nl_ip, bearer=nl_access)
    expect("NL released: API allowed again", r["status"] == 200, r)
    r = host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_tripwire"}, bearer=access)
    expect("tripwire switched off", r["status"] == 200, r)

    frontdoor_stage(nl_ip, jail_ip, fernet, access)

    # --- threat lists (real downloads from the HA container, one source at a time) ---
    sources = ["blocklist_de", "ipsum"] + (["abuseipdb"] if ABUSE_KEY else [])
    if not ABUSE_KEY:
        LOG.append("HAFW_E2E_ABUSEIPDB_KEY not set: AbuseIPDB stage skipped")
    entry_id = json.loads(host("GET", "/api/config/config_entries/entry?domain=ha_firewall", bearer=access)["body"])[0]["entry_id"]

    def select(ids, with_key=False):
        r = host("POST", "/api/config/config_entries/options/flow", "json", {"handler": entry_id}, bearer=access)
        fid = json.loads(r["body"])["flow_id"]
        r = host("POST", f"/api/config/config_entries/options/flow/{fid}", "json", {"next_step_id": "threat_lists"}, bearer=access)
        if json.loads(r["body"]).get("step_id") != "threat_lists":
            return r
        payload = {"threat_lists": ids, "ipsum_min_score": 2}
        if with_key:
            payload["abuseipdb_key"] = ABUSE_KEY
        return host("POST", f"/api/config/config_entries/options/flow/{fid}", "json", payload,
                    bearer=access, secret_body=with_key)

    def list_file(list_id):
        p = subprocess.run(["docker", "exec", "hafw-e2e-ha", "cat", f"/config/ha_firewall/threatlists/{list_id}.txt"],
                           capture_output=True, text=True)
        return p.stdout if p.returncode == 0 else ""

    def listed_v4(list_id):
        """Global IPv4 addresses on the list as stored (IPsum: score >= 2)."""
        out = []
        for line in list_file(list_id).splitlines():
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if list_id == "ipsum" and (len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) < 2):
                continue
            try:
                ip = ipaddress.ip_address(parts[0])
            except ValueError:
                continue
            if ip.version == 4 and ip.is_global:
                out.append(str(ip))
        return out

    probe = {}
    for list_id in sources:
        r = select([list_id], with_key=(list_id == "abuseipdb"))
        expect(f"{list_id}: selected alone (options saved)", json.loads(r["body"]).get("type") == "create_entry", r["body"])
        ok = wait_for(lambda: len(listed_v4(list_id)) >= 500, timeout=180, step=5)
        expect(f"{list_id}: downloaded and stored", ok)
        others = set().union(*(set(listed_v4(o)) for o in sources if o != list_id and list_file(o)))
        candidates = [ip for ip in listed_v4(list_id) if ip not in others]
        ip = candidates[0] if candidates else None
        expect(f"{list_id}: found an address only on this list", ip is not None)
        if ip is None:
            continue
        probe[list_id] = ip
        r = client("GET", "/api/", xff=ip, bearer=nl_access)
        expect(f"{list_id}: listed address blocked (403, generic)", r["status"] == 403 and "Access denied." in r["body"], r)
        time.sleep(11)
        st = json.loads(host("GET", "/api/states/sensor.ha_firewall_blocked_today", bearer=access)["body"])
        expect(f"{list_id}: blocked by rule threat_list", st.get("attributes", {}).get("last_rule") == "threat_list", st.get("attributes"))

    # Switch-off check isolated from the country filter: both off, then the probe must pass.
    if probe:
        last_id, ip = list(probe.items())[-1]
        host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_country_filter"}, bearer=access)
        if last_id != sources[-1]:
            # A later list (e.g. AbuseIPDB on a 429) gave no probe and is the one
            # selected now: select the probe's own list again. It is read from disk
            # and the index rebuilt in the executor, so allow a few seconds.
            select([last_id], with_key=(last_id == "abuseipdb"))
            wait_for(lambda: client("GET", "/api/", xff=ip, bearer=nl_access)["status"] == 403, timeout=60, step=2)
        r = client("GET", "/api/", xff=ip, bearer=nl_access)
        expect(f"{last_id}: still blocked with the country filter off (list row)", r["status"] == 403, r)
        host("POST", "/api/services/switch/turn_off", "json", {"entity_id": "switch.ha_firewall_threat_lists"}, bearer=access)
        r = client("GET", "/api/", xff=ip, bearer=nl_access)
        expect("threat lists off: listed address allowed", r["status"] == 200, r)
        host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_threat_lists"}, bearer=access)
        host("POST", "/api/services/switch/turn_on", "json", {"entity_id": "switch.ha_firewall_country_filter"}, bearer=access)
    select([])  # deselect: nothing more is downloaded

    # --- log hygiene ---
    logtxt = subprocess.run(["docker", "logs", "hafw-e2e-ha"], capture_output=True, text=True)
    full = logtxt.stdout + logtxt.stderr
    uid = unlock_path.rsplit("/", 1)[-1]
    expect("HA log contains no unlock id / TOTP secret", uid not in full and secret not in full, "")
    if ABUSE_KEY:
        expect("HA log contains no AbuseIPDB key", ABUSE_KEY not in full, "")
        expect("e2e request log contains no AbuseIPDB key", all(ABUSE_KEY not in line for line in LOG), "")
    expect("HA log has no tracebacks from ha_firewall", "Traceback" not in full or "ha_firewall" not in full.split("Traceback", 1)[1][:3000], "")
    errs = [l for l in full.splitlines() if "ha_firewall" in l and ("ERROR" in l or "WARNING" in l)]
    LOG.append("ha_firewall log lines (redacted):\n" + red("\n".join(errs[:40])))

    return _finish()


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        if "--keep" not in sys.argv:
            cleanup()
    sys.exit(rc)
