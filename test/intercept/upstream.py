#!/usr/bin/env python3
"""A stand-in for the two Anthropic hosts, for test/intercept-e2e.sh (no network).

Usage: upstream.py <cert> <key> <port-file> <count-file>
Listens on an ephemeral loopback port over TLS (the port goes to <port-file>), HTTP/1.1:
- GET  /v1/models          200 JSON: whether an authorization header arrived (never its value),
                           the Host it was sent, and which rewrite headers arrived (names)
- POST /v1/messages        stream true: Server-Sent Events, a second between the first event and
                           the rest (a test sees whether the proxy holds the stream back),
                           gzip-encoded when the client accepts gzip (as the real API answers);
                           otherwise one JSON answer. Counted in <count-file>.
- POST /v1/oauth/token     200 JSON
- GET  /v1/ws (Upgrade: websocket)  101, then echoes one text frame
- GET  /v1/big             200, 256 MiB of JSON-ish bytes (for a box that stops reading)
"""
import base64
import hashlib
import json
import socketserver
import ssl
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CERT, KEY, PORT_FILE, COUNT_FILE = sys.argv[1:5]
lock = threading.Lock()


def count():
    with lock:
        try:
            n = int(open(COUNT_FILE).read() or "0")
        except FileNotFoundError:
            n = 0
        open(COUNT_FILE, "w").write(str(n + 1))


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    REWRITE = ("x-http-method-override", "x-http-method", "x-method-override", "x-original-url",
               "x-rewrite-url", "x-original-method", "x-forwarded-host", "x-forwarded-for", "forwarded",
               "x-forwarded", "forwarded-for", "x-original-uri", "x-rewrite-uri", "x-real-ip",
               "x-client-ip", "x-envoy-original-path")

    def rewrite_headers(self):
        """The method-override, rewrite and forwarding headers that arrived (names only)."""
        return sorted(h for h in self.REWRITE if h in self.headers)

    def body(self):
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""

    def send_json(self, obj, status=200):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("request-id", "req_fake_1")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def chunk(self, data):
        z = getattr(self, "z", None)
        if z is not None:   # gzip, flushed per chunk so the stream keeps streaming
            data = z.compress(data) + z.flush(zlib.Z_SYNC_FLUSH)
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def do_GET(self):
        if self.path.split("?")[0] == "/v1/models":
            self.send_json({"data": [], "saw_authorization": "authorization" in self.headers,
                            "host": self.headers.get("host"),
                            "accept_encoding": self.headers.get("accept-encoding"),
                            "rewrite_headers": self.rewrite_headers()})
        elif self.path.split("?")[0] == "/v1/big":
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-length", str(256 << 20))
            self.end_headers()
            block = b"x" * (1 << 20)
            try:
                for _ in range(256):
                    self.wfile.write(block)
            except OSError:
                pass
        elif self.path == "/v1/ws" and self.headers.get("upgrade", "").lower() == "websocket":
            key = self.headers["sec-websocket-key"]
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            self.send_response(101)
            self.send_header("upgrade", "websocket")
            self.send_header("connection", "Upgrade")
            self.send_header("sec-websocket-accept", acc.decode())
            self.end_headers()
            self.wfile.flush()
            hdr = self.rfile.read(2)
            n = hdr[1] & 0x7F
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))
            self.wfile.write(bytes([0x81, len(data)]) + data)
            self.wfile.flush()
            self.close_connection = True
        else:
            self.send_json({"error": "not here"}, 404)

    def do_POST(self):
        raw = self.body()
        if self.path.startswith("/v1/messages"):
            count()
            req = json.loads(raw or b"{}")
            usage0 = {"input_tokens": 11, "cache_read_input_tokens": 3, "cache_creation_input_tokens": 0, "output_tokens": 1}
            if req.get("stream"):
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("request-id", "req_fake_2")
                self.z = None
                if "gzip" in (self.headers.get("accept-encoding") or ""):   # as the real API answers
                    self.z = zlib.compressobj(wbits=31)
                    self.send_header("content-encoding", "gzip")
                self.send_header("transfer-encoding", "chunked")
                self.end_headers()
                start = {"type": "message_start", "message": {"model": req.get("model"), "usage": usage0}}
                self.chunk(b"event: message_start\ndata: " + json.dumps(start).encode() + b"\n\n")
                time.sleep(1.0)
                # Model text that looks like a usage key: escaped inside the JSON string.
                text = {"type": "content_block_delta", "delta": {"type": "text_delta", "text": 'say "output_tokens": 999'}}
                self.chunk(b"event: content_block_delta\ndata: " + json.dumps(text).encode() + b"\n\n")
                delta = b"event: message_delta\ndata: " + json.dumps({"type": "message_delta", "usage": {"output_tokens": 7}}).encode() + b"\n\n"
                cut = delta.index(b"_tokens") + 3   # the key split across two chunks
                self.chunk(delta[:cut])
                time.sleep(0.2)
                self.chunk(delta[cut:])
                self.chunk(b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
                if self.z is not None:
                    tail = self.z.flush()
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(tail), tail))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            else:
                self.send_json({"type": "message", "model": req.get("model"),
                                "usage": dict(usage0, output_tokens=5), "got_bytes": len(raw)})
        elif self.path == "/v1/oauth/token":
            self.send_json({"access_token": "fake-access", "token_type": "bearer",
                            "rewrite_headers": self.rewrite_headers()})
        else:
            self.send_json({"error": "not here"}, 404)


class S(ThreadingHTTPServer):
    daemon_threads = True


srv = S(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
open(PORT_FILE, "w").write(str(srv.server_address[1]))
srv.serve_forever()
