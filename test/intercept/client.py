#!/usr/bin/env python3
"""Test client for test/intercept-e2e.sh: what curl can't show.

Usage: client.py sse <proxy-port> <cafile>   a streamed /v1/messages through the CONNECT proxy;
                                             prints JSON: status, seconds to the first event and
                                             to the end, the events seen
       client.py ws <proxy-port> <cafile>    a WebSocket upgrade on /v1/ws and one echoed frame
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
