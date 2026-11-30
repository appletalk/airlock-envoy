#!/usr/bin/env python3
"""Test client for test/intercept-e2e.sh: what curl can't show.

Usage: client.py sse <proxy-port> <cafile>   a streamed /v1/messages through the CONNECT proxy;
                                             prints JSON: status, seconds to the first event and
                                             to the end, the events seen
       client.py ws <proxy-port> <cafile>    a WebSocket upgrade on /v1/ws and one echoed frame
       client.py connect <proxy-port> <cafile> <authority> <server name>
                                             CONNECT to <authority>, then TLS with <server name>
                                             trusting <cafile> only; prints the CONNECT status and
                                             whether the TLS handshake (so our CA) succeeded
       client.py noread <proxy-port> <cafile> <tunnels> <seconds>
                                             that many tunnels, each a GET /v1/big whose answer
                                             is never read (a small receive buffer), held open
       client.py hog <proxy-port> <cafile> <tunnels> <MiB>
                                             that many tunnels, each a POST whose body stops one
                                             byte short of its length (held by Envoy, never
                                             finished); prints how many were cut by Envoy
The fake login token it sends is FAKETOKEN-..., which the test then looks for in every file
the proxy wrote (it must be in none).
"""
import http.client
import json
import os
import socket
import ssl
import sys
import time

TOKEN = "Bearer sk-ant-oat01-FAKETOKEN-0123456789abcdefghijklmnopqrstuvwxyz"
mode, port, cafile = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ctx = ssl.create_default_context(cafile=cafile)

if mode == "sse":
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    c.set_tunnel("api.anthropic.com", 443)
    body = json.dumps({"model": "claude-test", "stream": True, "max_tokens": 5,
                       "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
                       "messages": [{"role": "user", "content": "hello"}]})
    t0 = time.monotonic()
    c.request("POST", "/v1/messages?beta=true", body=body,
              headers={"content-type": "application/json", "authorization": TOKEN, "accept-encoding": "gzip"})
    r = c.getresponse()
    first = None
    events = []
    while True:
        line = r.readline()
        if not line:
            break
        if line.startswith(b"event: "):
            if first is None:
                first = time.monotonic() - t0
            events.append(line[7:].strip().decode())
    print(json.dumps({"status": r.status, "first": first, "total": time.monotonic() - t0, "events": events}))
elif mode == "ws":
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        head += s.recv(1)
    assert head.startswith(b"HTTP/1.1 200"), head
    t = ctx.wrap_socket(s, server_hostname="api.anthropic.com")
    t.sendall(b"GET /v1/ws HTTP/1.1\r\nHost: api.anthropic.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
              b"Authorization: " + TOKEN.encode() + b"\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        head += t.recv(1)
    status = head.split(b"\r\n", 1)[0].decode()
    if " 101 " not in status + " ":
        print(json.dumps({"status": status}))
        sys.exit(0)
    data = b"ping-test"
    mask = os.urandom(4)
    t.sendall(bytes([0x81, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    hdr = t.recv(2)
    echo = t.recv(hdr[1] & 0x7F)
    print(json.dumps({"status": status, "echo": echo.decode()}))
elif mode == "hog":
    n, mib = int(sys.argv[4]), int(sys.argv[5])
    size = mib << 20
    chunk = b"x" * (1 << 20)
    conns, cut = [], 0
    for i in range(n):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=20)
            s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                head += s.recv(1)
            t = ctx.wrap_socket(s, server_hostname="api.anthropic.com")
            t.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\ncontent-type: application/json\r\n"
                      b"content-length: %d\r\n\r\n" % size)
            left = size - 1
            while left > 0:
                k = min(left, len(chunk))
                t.sendall(chunk[:k])
                left -= k
            conns.append(t)
        except (OSError, ssl.SSLError):
            cut += 1
    time.sleep(3)
    for t in conns:
        try:
            t.settimeout(0.5)
            if t.recv(1) in (b"",):
                cut += 1
            else:
                cut += 1   # an answer before the body ended: Envoy gave up on it
        except socket.timeout:
            pass           # still held
        except (OSError, ssl.SSLError):
            cut += 1
    print(json.dumps({"tunnels": n, "cut": cut}))
elif mode == "connect":
    authority, sni = sys.argv[4], sys.argv[5]
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"CONNECT " + authority.encode() + b" HTTP/1.1\r\nHost: " + authority.encode() + b"\r\n\r\n")
    head = b""
    while b"\r\n\r\n" not in head:
        c = s.recv(1)
        if not c:
            break
        head += c
    status = head.split(b"\r\n", 1)[0].decode(errors="replace")
    tls = "not tried"
    if " 200 " in status + " ":
        try:
            ctx.wrap_socket(s, server_hostname=sni).close()
            tls = "ok"
        except (OSError, ssl.SSLError) as e:
            tls = "failed: " + type(e).__name__
    print(json.dumps({"connect": status, "tls": tls}))
elif mode == "noread":
    n, secs = int(sys.argv[4]), float(sys.argv[5])
    held = []
    for i in range(n):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.settimeout(10)
        s.connect(("127.0.0.1", port))
        s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        t = ctx.wrap_socket(s, server_hostname="api.anthropic.com")
        t.sendall(b"GET /v1/big HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
        held.append(t)
    time.sleep(secs)
    print(json.dumps({"tunnels": n}))

