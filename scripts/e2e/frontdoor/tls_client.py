"""Stdlib TLS client for the front-door prototype (runs in python:3.14-slim).

python tls_client.py HOST PORT SRC_IP SNI PATH
Prints one JSON line and always exits 0.
"""
import json, socket, ssl, sys


def _unchunk(data: bytes) -> bytes:
    out = bytearray()
    while data:
        line, sep, data = data.partition(b"\r\n")
        if not sep:
            break
        size_txt = line.split(b";", 1)[0].strip()
        if not size_txt:
            continue
        size = int(size_txt, 16)
        if size == 0:
            break
        out += data[:size]
        data = data[size:]
        if data.startswith(b"\r\n"):
            data = data[2:]
    return bytes(out)


def _parse_http(raw: bytes) -> tuple[int | None, str]:
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        return None, ""
    parts = head.split(b"\r\n", 1)[0].split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers: dict[bytes, bytes] = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            key, value = line.split(b":", 1)
            headers[key.strip().lower()] = value.strip()
    if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        rest = _unchunk(rest)
    elif b"content-length" in headers:
        rest = rest[: int(headers[b"content-length"])]
    return status, rest.decode(errors="replace")


def run(host: str, port: str, src: str, sni: str, path: str) -> dict:
    result: dict = {"tls": False, "status": None, "body": "", "error": None}
    sock = None
    wrapped = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=10)
        sock.sendall(f"PROXY TCP4 {src} 10.231.78.30 40000 {port}\r\n".encode("ascii"))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        wrapped = ctx.wrap_socket(sock, server_hostname=sni)
        result["tls"] = True
        wrapped.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {sni}\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            )
        )
        wrapped.settimeout(10)
        chunks: list[bytes] = []
        while True:
            try:
                block = wrapped.recv(65536)
            except TimeoutError:
                if not chunks:
                    raise
                break
            if not block:
                break
            chunks.append(block)
        status, body = _parse_http(b"".join(chunks))
        result["status"] = status
        result["body"] = body
    except Exception as err:
        result["error"] = type(err).__name__
    finally:
        for item in (wrapped, sock):
            if item is not None:
                try:
                    item.close()
                except OSError:
                    pass
    return result


def main() -> None:
    try:
        host, port, src, sni, path = sys.argv[1:6]
    except ValueError:
        print(json.dumps({"tls": False, "status": None, "body": "", "error": "ValueError"}))
        return
    print(json.dumps(run(host, port, src, sni, path)))


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print(json.dumps({"tls": False, "status": None, "body": "", "error": type(err).__name__}))
    sys.exit(0)
