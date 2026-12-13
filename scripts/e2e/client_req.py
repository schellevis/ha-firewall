# Runs INSIDE the client container: python client_req.py METHOD URL [json|form] [body] [xff] [bearer]
import sys, json, urllib.request, urllib.parse, urllib.error
method, url, kind, body, xff, bearer = (sys.argv[1:] + [""] * 6)[:6]
if body == "-":
    body = sys.stdin.read()
data = None; headers = {}
if kind == "json" and body:
    data = body.encode(); headers["Content-Type"] = "application/json"
elif kind == "form" and body:
    data = body.encode(); headers["Content-Type"] = "application/x-www-form-urlencoded"
if xff: headers["X-Forwarded-For"] = xff
if bearer: headers["Authorization"] = "Bearer " + bearer
req = urllib.request.Request(url, data=data, method=method, headers=headers)
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        print(json.dumps({"status": r.status, "ctype": r.headers.get("Content-Type"), "body": r.read().decode(errors="replace")[:5000000]}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "ctype": e.headers.get("Content-Type"), "body": e.read().decode(errors="replace")[:5000000]}))
